<?php

use App\Services\Execution\ExecutionGate;
use App\Services\Execution\ProcessOutcome;
use App\Services\Execution\ProcessRunner;
use App\Services\ScopeEnforcer\ApprovalResult;
use App\Services\ScopeEnforcer\Decision;
use App\Services\ScopeEnforcer\ScopeEnforcerApprovalClient;
use App\Services\ScopeEnforcer\ScopeEnforcerClient;
use App\Services\ScopeEnforcer\ValidationRequest;
use App\Services\ScopeEnforcer\ValidationResult;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;

/*
| Phase 4 — REAL approval flow against VM 2, NOTHING EXECUTED. Opt-in only:
|     SHELLSEEK_VM2_APPROVAL=1 ./vendor/bin/pest --group=vm2-approval
| Excluded from the default suite (phpunit.xml). Writes to the VM 2 audit log (request ids IT4APP-<ULID>).
|
| validate (real) -> approve (real, only for a WARNING, via the real ScopeEnforcerApprovalClient) ->
| ExecutionGate::authorizeApproved with the REAL signing secret (dry). ExecutionService is never called; the
| ProcessRunner is a stub that fails the test if reached. No secrets are written to the report.
| Needs VM 2 with APPROVAL_ENABLED=true and the same approval token on both sides.
*/

uses()->group('vm2-approval');

const VM2A_HOST = '192.168.140.20';
const VM2A_TARGET = '192.0.2.1'; // TEST-NET-1, in scope in policy 2.1.0, never a real host

function vm2aRequest(array $parameters, string $tool = 'nmap', string $action = 'service_detection'): ValidationRequest
{
    return new ValidationRequest('IT4APP-'.Str::ulid(), $tool, $action, VM2A_TARGET, $parameters);
}

function vm2aCodes(ValidationResult $result): array
{
    $codes = [];
    foreach ($result->reasonDetails ?? [] as $detail) {
        if (is_string($detail['code'] ?? null)) {
            $codes[] = $detail['code'];
        }
    }

    return $codes;
}

function vm2aRecord(string $scenario, ValidationRequest $request, string $decision, string $approval, string $gate, string $note = ''): void
{
    $GLOBALS['vm2a_rows'][] = [$scenario, $request->requestId, trim($request->tool.' '.$request->action.' '.$request->target.' '.json_encode($request->parameters, JSON_UNESCAPED_SLASHES)), $decision, $approval, $gate, $note];

    $lines = [
        '# Phase 4 results — real approval flow against VM 2, no execution',
        '',
        '- Generated: '.now()->toIso8601String().' by `SHELLSEEK_VM2_APPROVAL=1 ./vendor/bin/pest --group=vm2-approval` on VM 1',
        '- Scope Enforcer: `'.config('scope_enforcer.base_url').'`',
        '- Nothing was executed: ExecutionService was never called and the ProcessRunner was a failing stub.',
        '- No secrets are contained in this file.',
        '',
        '| Scenario | request_id | Command | Validate | Approve | Gate | Note |',
        '|---|---|---|---|---|---|---|',
    ];
    foreach ($GLOBALS['vm2a_rows'] as $row) {
        $lines[] = '| '.implode(' | ', array_map(fn ($c) => str_replace(['|', "\n"], ['\\|', ' '], (string) $c), $row)).' |';
    }
    $path = $GLOBALS['vm2a_report'] ??= 'docs/integration/phase4-approval-results-'.now()->format('Ymd-His').'.md';
    file_put_contents(base_path($path), implode("\n", $lines)."\n");
    fwrite(STDERR, sprintf("\n    %-34s validate %-8s approve %-22s gate %s", $scenario, $decision, $approval, $gate));
}

function vm2aApproval(ApprovalResult $r): string
{
    return $r->isGranted() ? 'granted' : 'refused: '.$r->refusal->value;
}

function vm2aGate(ValidationRequest $request, ValidationResult $warning, ApprovalResult $approval, ?ValidationRequest $toExecute = null): string
{
    $decision = app(ExecutionGate::class)->authorizeApproved($request, $warning, $approval->grant, $toExecute ?? $request);

    return $decision->isAuthorized() ? 'authorized (NOT executed)' : 'refused: '.$decision->refusal->value;
}

beforeEach(function () {
    if (getenv('SHELLSEEK_VM2_APPROVAL') !== '1') {
        $this->markTestSkipped('opt-in: SHELLSEEK_VM2_APPROVAL=1');
    }
    Http::preventStrayRequests(false); // opt-in real calls to VM 2 only
    expect(parse_url(config('scope_enforcer.base_url'), PHP_URL_HOST))->toBe(VM2A_HOST);
    config(['scope_enforcer.signing_secret_file' => (string) env('SCOPE_ENFORCER_SIGNING_SECRET_FILE', '/home/dio/.se_signing_secret')]);
    $GLOBALS['vm2a_rows'] ??= [];

    app()->instance(ProcessRunner::class, new class implements ProcessRunner
    {
        public function run(array $argv, float $timeout, int $maxOutputBytes, array $env, string $cwd): ProcessOutcome
        {
            throw new LogicException('The approval run must never execute anything.');
        }
    });
});

it('A — approvable WARNING: approve gives a v3 approval, the gate authorizes it once (dry), a replay is refused', function () {
    $request = vm2aRequest(['-sV', '-p', '1-2000']);
    $warning = app(ScopeEnforcerClient::class)->validate($request);
    expect($warning->decision)->toBe(Decision::Warning)->and($warning->executionAllowed)->toBeFalse();

    $approval = app(ScopeEnforcerApprovalClient::class)->approve($request, vm2aCodes($warning));
    expect($approval->isGranted())->toBeTrue();
    expect($approval->grant->authorization->authVersion)->toBe(3)->and($approval->grant->approvedBy)->toBe('laravel-app')
        ->and($approval->grant->approvalOf)->toBe($request->requestId);

    $gate = vm2aGate($request, $warning, $approval);
    $replay = vm2aGate($request, $warning, $approval);
    vm2aRecord('A approve + gate', $request, 'WARNING (approvable='.var_export($warning->approvable, true).')', vm2aApproval($approval), $gate, 'v3 kind=approval, profile '.$approval->grant->profileId.', policy_changed='.var_export($approval->grant->policyChanged, true));
    vm2aRecord('A replay of the same approval', $request, 'WARNING', 'n/a', $replay, 'single use');

    expect($gate)->toBe('authorized (NOT executed)')->and($replay)->toStartWith('refused:');
});

it('B — approving the same request twice: VM 2 refuses the second one', function () {
    $request = vm2aRequest(['-sV', '-p', '1-2500']);
    $warning = app(ScopeEnforcerClient::class)->validate($request);
    expect($warning->decision)->toBe(Decision::Warning);

    $first = app(ScopeEnforcerApprovalClient::class)->approve($request, vm2aCodes($warning));
    $second = app(ScopeEnforcerApprovalClient::class)->approve($request, vm2aCodes($warning));
    vm2aRecord('B first approve', $request, 'WARNING', vm2aApproval($first), 'n/a');
    vm2aRecord('B second approve (same request)', $request, 'WARNING', vm2aApproval($second), 'n/a', 'expected: refused (already approved)');

    expect($first->isGranted())->toBeTrue()->and($second->isGranted())->toBeFalse();
});

it('C — a grant cannot authorize a changed command (edit must validate again)', function () {
    $request = vm2aRequest(['-sV', '-p', '1-3000']);
    $warning = app(ScopeEnforcerClient::class)->validate($request);
    expect($warning->decision)->toBe(Decision::Warning);
    $approval = app(ScopeEnforcerApprovalClient::class)->approve($request, vm2aCodes($warning));
    expect($approval->isGranted())->toBeTrue();

    $changed = new ValidationRequest($request->requestId, $request->tool, $request->action, $request->target, ['-sV', '-p', '1-3500']);
    $gate = vm2aGate($request, $warning, $approval, $changed);
    vm2aRecord('C changed port range, old approval', $changed, 'WARNING', vm2aApproval($approval), $gate, 'must be refused');

    expect($gate)->toStartWith('refused:');
});

it('D — DENY (-p 1-6000) is never approved', function () {
    $request = vm2aRequest(['-sV', '-p', '1-6000']);
    $result = app(ScopeEnforcerClient::class)->validate($request);
    $approval = app(ScopeEnforcerApprovalClient::class)->approve($request, vm2aCodes($result));
    $gate = vm2aGate($request, $result, $approval);
    vm2aRecord('D DENY cannot be approved', $request, $result->decision->value, vm2aApproval($approval), $gate);

    expect($result->decision)->toBe(Decision::Deny)->and($approval->isGranted())->toBeFalse()->and($gate)->toStartWith('refused:');
});

it('E — ALLOW is not approvable', function () {
    $request = vm2aRequest(['-sV', '-p', '80']);
    $result = app(ScopeEnforcerClient::class)->validate($request);
    $approval = app(ScopeEnforcerApprovalClient::class)->approve($request, vm2aCodes($result));
    vm2aRecord('E ALLOW is not a WARNING', $request, $result->decision->value, vm2aApproval($approval), 'n/a');

    expect($result->decision)->toBe(Decision::Allow)->and($approval->isGranted())->toBeFalse();
});
