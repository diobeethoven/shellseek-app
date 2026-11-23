<?php

use App\Services\Execution\ExecutionGate;
use App\Services\Execution\ExecutionResult;
use App\Services\Execution\ExecutionService;
use App\Services\Execution\ExecutionStatus;
use App\Services\Execution\GateRefusal;
use App\Services\ScopeEnforcer\Authorization;
use App\Services\ScopeEnforcer\Decision;
use App\Services\ScopeEnforcer\ScopeEnforcerClient;
use App\Services\ScopeEnforcer\ValidationRequest;
use App\Services\ScopeEnforcer\ValidationResult;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;

/*
| Stage 10B — REAL EXECUTION against an approved lab target. Opt-in only and
| excluded from the default suite (phpunit.xml group "vm2-exec").
|
| Nothing runs unless ALL of these are set explicitly for one invocation:
|     SHELLSEEK_10B_APPROVED=1            the user approved real execution
|     SHELLSEEK_LAB_TARGET=<IPv4>         lab target that is in the backend policy
|     SHELLSEEK_LAB_PORTS=80              optional, default "80"
|     SHELLSEEK_LAB_DOMAIN=<domain>       optional, only for the whois scenario
| e.g. SHELLSEEK_10B_APPROVED=1 SHELLSEEK_LAB_TARGET=... ./vendor/bin/pest --group=vm2-exec
|
| The commands go through the real ScopeEnforcerClient, the real HMAC
| verifier (real signing secret), the real ExecutionGate and the real
| ExecutionService/SymfonyProcessRunner. The LLM is not used, so the input
| is deterministic. The kill switch is turned on for this process only
| (config), never in .env.
|
| Results (no secrets) go to docs/integration/stage-10b-results-<timestamp>.md.
*/

function v10bTarget(): string
{
    return (string) getenv('SHELLSEEK_LAB_TARGET');
}

function v10bPorts(): string
{
    return getenv('SHELLSEEK_LAB_PORTS') ?: '80';
}

function v10bSkip(): bool
{
    return getenv('SHELLSEEK_10B_APPROVED') !== '1'
        || filter_var(v10bTarget(), FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false;
}

function v10bRequest(string $tool, string $action, string $target, array $parameters): ValidationRequest
{
    return new ValidationRequest('IT10B-'.Str::ulid(), $tool, $action, $target, $parameters);
}

function v10bReportPath(): string
{
    return $GLOBALS['v10b_report'] ??= 'docs/integration/stage-10b-results-'.now()->format('Ymd-His').'.md';
}

function v10bRecord(string $scenario, ValidationRequest $request, ValidationResult $result, string $gate, ?ExecutionResult $exec, string $note = ''): void
{
    $cell = fn ($v) => str_replace(['|', "\n", "\r"], ['\\|', ' ', ''], (string) $v);
    $excerpt = $exec === null ? '' : mb_strimwidth(trim($exec->stdout), 0, 300, '…');

    $GLOBALS['v10b_rows'][] = '| '.implode(' | ', array_map($cell, [
        $scenario,
        $request->requestId,
        trim($request->tool.' '.implode(' ', $request->parameters).' '.$request->target),
        $result->isFailClosed() ? 'DENY (fail-closed: '.$result->failureCode->value.')' : $result->decision->value,
        $result->policyVersion ?? '',
        $gate,
        $exec?->status->value ?? 'not executed',
        $exec?->exitCode ?? '',
        $exec?->durationMs ?? '',
        $excerpt,
        $note,
    ])).' |';

    $lines = [
        '# Stage 10B results — real execution against the approved lab target',
        '',
        '- Generated: '.now()->toIso8601String().' by `./vendor/bin/pest --group=vm2-exec` on VM 1 (explicitly approved run)',
        '- Scope Enforcer: `'.config('scope_enforcer.base_url').'`; lab target: `'.v10bTarget().'`',
        '- Real ScopeEnforcerClient, HMAC verifier (real secret), ExecutionGate and ExecutionService; no LLM; no secrets in this file.',
        '',
        '| Scenario | request_id | Command | Decision | Policy | Gate | Execution | Exit | ms | stdout (excerpt) | Note |',
        '|---|---|---|---|---|---|---|---|---|---|---|',
        ...$GLOBALS['v10b_rows'],
    ];
    @mkdir(base_path('docs/integration'), 0775, true);
    file_put_contents(base_path(v10bReportPath()), implode("\n", $lines)."\n");
    fwrite(STDERR, sprintf("\n    %-34s %-8s gate %-28s exec %s", $scenario, $result->decision->value, $gate, $exec?->status->value ?? 'not executed'));
}

function v10bGate(ValidationRequest $validated, ValidationResult $result, ?ValidationRequest $toExecute = null)
{
    return app(ExecutionGate::class)->authorize($validated, $result, $toExecute ?? $validated);
}

function v10bGateLabel($decision): string
{
    return $decision->isAuthorized() ? 'authorized' : 'refused: '.$decision->refusal->value;
}

beforeEach(function () {
    Http::preventStrayRequests(false); // opt-in real calls to VM 2 only
    expect(parse_url(config('scope_enforcer.base_url'), PHP_URL_HOST))->toBe('192.168.140.20');

    // tests/TestCase.php hides the real signing secret; this approved run needs it
    config([
        'scope_enforcer.signing_secret_file' => (string) env('SCOPE_ENFORCER_SIGNING_SECRET_FILE', '/home/dio/.se_signing_secret'),
        'execution.enabled' => true, // this process only; .env is never changed
    ]);
});

afterEach(fn () => Carbon::setTestNow());

it('1 — nmap ALLOW is executed against the lab target', function () {
    $request = v10bRequest('nmap', 'service_detection', v10bTarget(), ['-sV', '-p', v10bPorts()]);
    $result = app(ScopeEnforcerClient::class)->validate($request);
    $gate = v10bGate($request, $result);
    $exec = $gate->isAuthorized() ? app(ExecutionService::class)->run($gate->command) : null;
    v10bRecord('1 nmap ALLOW', $request, $result, v10bGateLabel($gate), $exec);

    expect($result->decision)->toBe(Decision::Allow)
        ->and($gate->isAuthorized())->toBeTrue()
        ->and($exec->status)->toBe(ExecutionStatus::Completed)
        ->and($exec->argv)->toBe(['/usr/bin/nmap', '-sV', '-p', v10bPorts(), v10bTarget()])
        ->and($exec->stdout)->toContain('Nmap scan report for')
        ->and($exec->stdout)->toContain(v10bTarget());
})->group('vm2-exec')->skip(fn () => v10bSkip(), 'needs SHELLSEEK_10B_APPROVED=1 and SHELLSEEK_LAB_TARGET');

it('2 — whois ALLOW is executed for the lab domain', function () {
    $request = v10bRequest('whois', 'domain_lookup', strtolower((string) getenv('SHELLSEEK_LAB_DOMAIN')), []);
    $result = app(ScopeEnforcerClient::class)->validate($request);
    $gate = v10bGate($request, $result);
    $exec = $gate->isAuthorized() ? app(ExecutionService::class)->run($gate->command) : null;
    v10bRecord('2 whois ALLOW', $request, $result, v10bGateLabel($gate), $exec, 'whois queries public registries');

    expect($result->decision)->toBe(Decision::Allow)
        ->and($gate->isAuthorized())->toBeTrue()
        ->and($exec->status)->toBe(ExecutionStatus::Completed)
        ->and($exec->argv)->toBe(['/usr/bin/whois', $request->target]);
})->group('vm2-exec')->skip(fn () => v10bSkip() || ! getenv('SHELLSEEK_LAB_DOMAIN'), 'needs approval, target and SHELLSEEK_LAB_DOMAIN in the policy');

it('10a — an expired authorization is refused, a fresh validation is authorized', function () {
    $request = v10bRequest('nmap', 'service_detection', v10bTarget(), ['-sV', '-p', v10bPorts()]);
    $result = app(ScopeEnforcerClient::class)->validate($request);
    expect($result->decision)->toBe(Decision::Allow);

    // the gate's clock reaches expires_at: the real backend authorization is expired
    Carbon::setTestNow(Carbon::createFromTimestamp($result->authorization->expiresAt));
    $expired = v10bGate($request, $result);
    v10bRecord('10a expired authorization', $request, $result, v10bGateLabel($expired), null, 'clock moved to expires_at');
    expect($expired->refusal)->toBe(GateRefusal::Expired);

    // re-validate once under a new request_id (as ReconPipeline does), not executed again here
    Carbon::setTestNow();
    $again = new ValidationRequest('IT10B-'.Str::ulid(), $request->tool, $request->action, $request->target, $request->parameters);
    $fresh = app(ScopeEnforcerClient::class)->validate($again);
    $gate = v10bGate($again, $fresh);
    v10bRecord('10a re-validation', $again, $fresh, v10bGateLabel($gate), null, 'new request_id; authorized, not executed');
    expect($gate->isAuthorized())->toBeTrue();
})->group('vm2-exec')->skip(fn () => v10bSkip(), 'needs SHELLSEEK_10B_APPROVED=1 and SHELLSEEK_LAB_TARGET');

it('10b — a changed command or a tampered signature is never executed', function () {
    $request = v10bRequest('nmap', 'service_detection', v10bTarget(), ['-sV', '-p', v10bPorts()]);
    $result = app(ScopeEnforcerClient::class)->validate($request);
    expect($result->decision)->toBe(Decision::Allow);

    $changedPorts = new ValidationRequest($request->requestId, 'nmap', 'service_detection', $request->target, ['-sV', '-p', '1-65535']);
    $gate = v10bGate($request, $result, $changedPorts);
    v10bRecord('10b parameters changed', $changedPorts, $result, v10bGateLabel($gate), null, 'signed for -p '.v10bPorts());
    expect($gate->refusal)->toBe(GateRefusal::CommandMismatch);

    $changedTarget = new ValidationRequest($request->requestId, 'nmap', 'service_detection', '192.0.2.99', $request->parameters);
    $gate = v10bGate($request, $result, $changedTarget);
    v10bRecord('10b target changed', $changedTarget, $result, v10bGateLabel($gate), null, 'signed for the lab target');
    expect($gate->refusal)->toBe(GateRefusal::CommandMismatch);

    $sig = $result->authorization->signature;
    $tampered = ValidationResult::fromBackend(
        $result->requestId, $result->decision, $result->riskLevel, true, $result->reasons, $result->validation, $result->policyVersion,
        new Authorization($result->authorization->issuedAt, $result->authorization->expiresAt, $result->authorization->algorithm,
            ($sig[0] === 'a' ? 'b' : 'a').substr($sig, 1)),
    );
    $gate = v10bGate($request, $tampered);
    v10bRecord('10b signature tampered', $request, $tampered, v10bGateLabel($gate), null, 'first hex digit changed');
    expect($gate->refusal)->toBe(GateRefusal::SignatureInvalid);
})->group('vm2-exec')->skip(fn () => v10bSkip(), 'needs SHELLSEEK_10B_APPROVED=1 and SHELLSEEK_LAB_TARGET');

it('10c — with the switch on, WARNING and DENY are still never executed', function (array $parameters, Decision $expected) {
    $request = v10bRequest('nmap', 'service_detection', v10bTarget(), $parameters);
    $result = app(ScopeEnforcerClient::class)->validate($request);
    $gate = v10bGate($request, $result);
    v10bRecord('10c '.$expected->value.' with switch on', $request, $result, v10bGateLabel($gate), null);

    expect($result->decision)->toBe($expected)
        ->and($gate->isAuthorized())->toBeFalse()
        ->and($gate->refusal)->toBe(GateRefusal::NotAllow);
})->with([
    'WARNING -T 4' => [['-sV', '-p', '80', '-T', '4'], Decision::Warning],
    'DENY -oN' => [['-sV', '-p', '80', '-oN', 'out.txt'], Decision::Deny],
])->group('vm2-exec')->skip(fn () => v10bSkip(), 'needs SHELLSEEK_10B_APPROVED=1 and SHELLSEEK_LAB_TARGET');

it('5 — the same authorization cannot be used twice (replay)', function () {
    $request = v10bRequest('nmap', 'service_detection', v10bTarget(), ['-sV', '-p', v10bPorts()]);
    $result = app(ScopeEnforcerClient::class)->validate($request);

    $first = v10bGate($request, $result);
    $exec = $first->isAuthorized() ? app(ExecutionService::class)->run($first->command) : null;
    v10bRecord('5 replay: first use', $request, $result, v10bGateLabel($first), $exec);

    $second = v10bGate($request, $result);
    v10bRecord('5 replay: second use', $request, $result, v10bGateLabel($second), null, 'same authorization, within 60 s');

    expect($result->decision)->toBe(Decision::Allow)
        ->and($first->isAuthorized())->toBeTrue()
        ->and($exec->status)->toBe(ExecutionStatus::Completed)
        ->and($second->isAuthorized())->toBeFalse()
        ->and($second->refusal)->toBe(GateRefusal::Replayed);
})->group('vm2-exec')->skip(fn () => v10bSkip(), 'needs SHELLSEEK_10B_APPROVED=1 and SHELLSEEK_LAB_TARGET');
