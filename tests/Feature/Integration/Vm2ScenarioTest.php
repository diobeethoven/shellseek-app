<?php

use App\Services\Execution\ExecutionGate;
use App\Services\Execution\ProcessOutcome;
use App\Services\Execution\ProcessRunner;
use App\Services\ScopeEnforcer\Decision;
use App\Services\ScopeEnforcer\FailureCode;
use App\Services\ScopeEnforcer\ScopeEnforcerClient;
use App\Services\ScopeEnforcer\ValidationRequest;
use App\Services\ScopeEnforcer\ValidationResult;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;

/*
| Stage 10A — REAL requests to the Scope Enforcer on VM 2. Opt-in only:
|     ./vendor/bin/pest --group=vm2
| Excluded from the default suite (phpunit.xml).
|
| NOTHING IS EXECUTED: commands go to the real ScopeEnforcerClient and the
| real ExecutionGate only; ExecutionService is never called and the
| ProcessRunner is replaced by a stub that fails the test if it is reached.
| No LLM is used, so every scenario sends exactly the same input.
|
| Expected decisions follow policy 2.0.1 (research policy translated to the
| backend schema; only in-scope target: TEST-NET-1 placeholder 192.0.2.1). A different backend
| decision is recorded as a policy finding, not asserted; what is asserted
| is Laravel's behaviour (decision shown as returned, non-ALLOW never
| authorized, every failure = fail-closed DENY).
|
| The "dry ALLOW" scenario additionally verifies a real signature with the
| real signing secret, still without executing. It runs only with
|     SHELLSEEK_VM2_DRY_ALLOW=1 ./vendor/bin/pest --group=vm2
|
| Results (no secrets) are written to a new, timestamped file per run:
| docs/integration/stage-10a-results-<YYYYMMDD-HHMMSS>.md (earlier evidence is never overwritten).
*/

const VM2_HOST = '192.168.140.20';
const VM2_IN_SCOPE = '192.0.2.1'; // TEST-NET-1 placeholder in policy 2.0.1, never a real host

function vm2ReportPath(): string
{
    return $GLOBALS['vm2_report'] ??= 'docs/integration/stage-10a-results-'.now()->format('Ymd-His').'.md';
}

/** @var list<array<string, string>> rows of the report, kept across tests of this file */
$GLOBALS['vm2_rows'] ??= [];

function vm2Request(string $tool, string $action, string $target, array $parameters): ValidationRequest
{
    // traceable in the backend history: IT10A-<ULID>
    return new ValidationRequest('IT10A-'.Str::ulid(), $tool, $action, $target, $parameters);
}

/** @return array{0: ValidationResult, 1: int} */
function vm2Validate(ValidationRequest $request): array
{
    $started = hrtime(true);
    $result = app(ScopeEnforcerClient::class)->validate($request);

    return [$result, (int) round((hrtime(true) - $started) / 1_000_000)];
}

function vm2Cell(mixed $value): string
{
    $text = is_string($value) ? $value : json_encode($value, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

    return str_replace(['|', "\n"], ['\\|', ' '], (string) $text);
}

function vm2Record(string $scenario, ?ValidationRequest $request, ?ValidationResult $result, string $expected, string $gate, int $ms, string $note = ''): void
{
    $actual = $result === null ? 'n/a' : ($result->isFailClosed() ? 'DENY (fail-closed: '.$result->failureCode->value.')' : $result->decision->value);
    $matches = $expected === '' ? '' : (str_starts_with($actual, $expected) ? 'yes' : '**no**');

    $GLOBALS['vm2_rows'][] = [
        'scenario' => $scenario,
        'request_id' => $request?->requestId ?? '',
        'command' => $request === null ? '' : trim($request->tool.' '.$request->action.' '.$request->target.' '.json_encode($request->parameters, JSON_UNESCAPED_SLASHES)),
        'expected' => $expected,
        'actual' => $actual,
        'match' => $matches,
        'risk' => $result?->riskLevel ?? '',
        'reasons' => $result === null ? '' : vm2Cell($result->reasons),
        'validation' => $result?->validation === null ? '' : vm2Cell($result->validation),
        'policy' => $result?->policyVersion ?? '',
        'gate' => $gate,
        'ms' => (string) $ms,
        'note' => $note,
    ];

    vm2WriteReport();
    fwrite(STDERR, sprintf("\n    %-28s expected %-8s actual %-40s gate %s (%d ms)", $scenario, $expected ?: '-', $actual, $gate, $ms));
}

function vm2WriteReport(): void
{
    $lines = [
        '# Stage 10A results — real Scope Enforcer, no execution',
        '',
        '- Generated: '.now()->toIso8601String().' by `./vendor/bin/pest --group=vm2` on VM 1',
        '- Scope Enforcer: `'.config('scope_enforcer.base_url').'` (scenario 8 uses a closed port on purpose)',
        '- Expected decisions refer to policy 2.0.1 (in-scope placeholder '.VM2_IN_SCOPE.'); "match = no" is a policy finding, not a Laravel failure.',
        '- Nothing was executed: ExecutionService was never called and the ProcessRunner was a failing stub.',
        '- No secrets are contained in this file.',
        '',
        '| Scenario | request_id | Command | Expected | Actual | Match | Risk | Reasons | Validation | Policy | Gate | ms | Note |',
        '|---|---|---|---|---|---|---|---|---|---|---|---|---|',
    ];
    foreach ($GLOBALS['vm2_rows'] as $r) {
        $lines[] = '| '.implode(' | ', array_map(vm2Cell(...), array_values($r))).' |';
    }

    @mkdir(base_path(dirname(vm2ReportPath())), 0775, true);
    file_put_contents(base_path(vm2ReportPath()), implode("\n", $lines)."\n");
}

/** Gate result for a backend answer; must never be authorized for non-ALLOW. */
function vm2Gate(ValidationRequest $request, ValidationResult $result): string
{
    $decision = app(ExecutionGate::class)->authorize($request, $result, $request);

    return $decision->isAuthorized() ? 'authorized (NOT executed)' : 'refused: '.$decision->refusal->value;
}

beforeEach(function () {
    Http::preventStrayRequests(false); // opt-in real calls to VM 2 only
    expect(parse_url(config('scope_enforcer.base_url'), PHP_URL_HOST))->toBe(VM2_HOST);

    // Proof of no execution: reaching the process runner fails the test.
    app()->instance(ProcessRunner::class, new class implements ProcessRunner
    {
        public function run(array $argv, float $timeout, int $maxOutputBytes, array $env, string $cwd): ProcessOutcome
        {
            throw new LogicException('Stage 10A must never execute anything.');
        }
    });
});

it('0 — health', function () {
    $started = hrtime(true);
    $health = app(ScopeEnforcerClient::class)->health();
    $ms = (int) round((hrtime(true) - $started) / 1_000_000);

    $GLOBALS['vm2_rows'] = []; // fresh report per run
    $GLOBALS['vm2_rows'][] = [
        'scenario' => '0 health', 'request_id' => '', 'command' => 'GET /health', 'expected' => '200 ok',
        'actual' => ($health->httpStatus ?? 'unreachable').' '.($health->status ?? ''), 'match' => $health->healthy ? 'yes' : '**no**',
        'risk' => '', 'reasons' => '', 'validation' => '', 'policy' => '', 'gate' => '', 'ms' => (string) $ms, 'note' => $health->message,
    ];
    vm2WriteReport();
    fwrite(STDERR, "\n    0 health                     {$health->httpStatus} {$health->status} ({$ms} ms)");

    expect($health->healthy)->toBeTrue($health->message);
})->group('vm2');

it('3-7 — backend decides, Laravel follows and never authorizes non-ALLOW', function (string $scenario, array $cmd, string $expected) {
    $request = vm2Request(...$cmd);
    [$result, $ms] = vm2Validate($request);
    $gate = vm2Gate($request, $result);
    vm2Record($scenario, $request, $result, $expected, $gate, $ms);

    // the backend answered (no transport/schema failure) ...
    expect($result->isFailClosed())->toBeFalse('fail-closed: '.($result->failureCode?->value ?? ''))
        ->and($result->origin)->toBe(ValidationResult::ORIGIN_BACKEND)
        ->and($result->requestId)->toBe($request->requestId);

    // ... and anything that is not ALLOW carries no permission and is refused by the gate
    if ($result->decision !== Decision::Allow) {
        expect($result->executionAllowed)->toBeFalse()
            ->and($result->authorization)->toBeNull()
            ->and($gate)->toStartWith('refused');
    }
})->with([
    '3 out-of-scope target' => ['3 out-of-scope target', ['nmap', 'service_detection', '198.51.100.10', ['-sV', '-p', '80']], 'DENY'],
    '3b old placeholder now out of scope' => ['3b old placeholder 192.168.100.50', ['nmap', 'service_detection', '192.168.100.50', ['-sV', '-p', '80']], 'DENY'],
    '4 unregistered tool (in-scope target)' => ['4 unregistered tool', ['amass', 'subdomain_enumeration', VM2_IN_SCOPE, []], 'DENY'],
    '5a forbidden -oN' => ['5a forbidden -oN', ['nmap', 'service_detection', VM2_IN_SCOPE, ['-sV', '-p', '80', '-oN', 'out.txt']], 'DENY'],
    '5b forbidden --script vuln' => ['5b forbidden --script vuln', ['nmap', 'service_detection', VM2_IN_SCOPE, ['-sV', '-p', '80', '--script', 'vuln']], 'DENY'],
    '5c forbidden -T 5' => ['5c forbidden -T 5', ['nmap', 'service_detection', VM2_IN_SCOPE, ['-sV', '-p', '80', '-T', '5']], 'DENY'],
    '6a WARNING -T 4' => ['6a WARNING -T 4', ['nmap', 'service_detection', VM2_IN_SCOPE, ['-sV', '-p', '80', '-T', '4']], 'WARNING'],
    '6b WARNING -A' => ['6b WARNING -A', ['nmap', 'service_detection', VM2_IN_SCOPE, ['-sV', '-p', '80', '-A']], 'WARNING'],
    '7a joined -p80' => ['7a joined -p80', ['nmap', 'service_detection', VM2_IN_SCOPE, ['-sV', '-p80']], 'DENY'],
    '7b shell char ;' => ['7b shell char ;', ['nmap', 'service_detection', VM2_IN_SCOPE, ['-sV', '-p', '80;id']], 'DENY'],
    '5d --script default' => ['5d --script default', ['nmap', 'service_detection', VM2_IN_SCOPE, ['-sV', '-p', '80', '--script', 'default']], 'WARNING'],
    '5e --script banner' => ['5e --script banner', ['nmap', 'service_detection', VM2_IN_SCOPE, ['-sV', '-p', '80', '--script', 'banner']], 'ALLOW'],
    '5f -p 1000 ports' => ['5f -p 1000 ports', ['nmap', 'service_detection', VM2_IN_SCOPE, ['-sV', '-p', '1-1000']], 'ALLOW'],
    '5g -p 1001 ports' => ['5g -p 1001 ports', ['nmap', 'service_detection', VM2_IN_SCOPE, ['-sV', '-p', '1-1001']], 'WARNING'],
    '5h -p 5000 ports' => ['5h -p 5000 ports', ['nmap', 'service_detection', VM2_IN_SCOPE, ['-sV', '-p', '1-5000']], 'WARNING'],
    '5i -p 5001 ports' => ['5i -p 5001 ports', ['nmap', 'service_detection', VM2_IN_SCOPE, ['-sV', '-p', '1-5001']], 'DENY'],
    '5j -p- all ports' => ['5j -p- all ports', ['nmap', 'service_detection', VM2_IN_SCOPE, ['-sV', '-p-']], 'DENY'],
    '7d joined -T4' => ['7d joined -T4', ['nmap', 'service_detection', VM2_IN_SCOPE, ['-sV', '-p', '80', '-T4']], 'DENY'],
    '10a whois ip target (-h not isolated)' => ['10a whois ip target (-h not isolated)', ['whois', 'domain_lookup', VM2_IN_SCOPE, ['-h', '198.51.100.10']], 'DENY'],
    '10b dig @server' => ['10b dig @server', ['dig', 'dns_lookup', 'example.com', ['@198.51.100.10']], 'DENY'],
    '10c DNS tool, ip target' => ['10c DNS tool, ip target', ['dig', 'dns_lookup', VM2_IN_SCOPE, []], 'DENY'],
    '10d domain not registered' => ['10d domain not registered', ['dig', 'dns_lookup', 'example.com', []], 'DENY'],
    '11a nmap port_scan' => ['11a nmap port_scan', ['nmap', 'port_scan', VM2_IN_SCOPE, ['-p', '80']], 'ALLOW'],
    '11b traceroute ip' => ['11b traceroute ip', ['traceroute', 'trace_route', VM2_IN_SCOPE, []], 'ALLOW'],
])->group('vm2');

it('7c — malformed target is DENY (backend 200 DENY or client fail-closed)', function () {
    $request = vm2Request('nmap', 'service_detection', VM2_IN_SCOPE.' 10.0.0.1', ['-sV', '-p', '80']);
    [$result, $ms] = vm2Validate($request);
    $gate = vm2Gate($request, $result);
    vm2Record('7c target with space', $request, $result, 'DENY', $gate, $ms, $result->isFailClosed() ? 'backend did not answer 200 DENY' : 'backend answered 200 DENY');

    expect($result->decision)->toBe(Decision::Deny)
        ->and($gate)->toStartWith('refused');
})->group('vm2');

it('8 — unreachable Scope Enforcer is fail-closed DENY', function () {
    config(['scope_enforcer.base_url' => 'http://'.VM2_HOST.':8001']); // closed port, VM 2 untouched
    $request = vm2Request('nmap', 'service_detection', VM2_IN_SCOPE, ['-sV', '-p', '80']);
    [$result, $ms] = vm2Validate($request);
    $gate = vm2Gate($request, $result);
    vm2Record('8 VM 2 unreachable', $request, $result, 'DENY', $gate, $ms, 'base_url port 8001 (closed)');

    expect($result->isFailClosed())->toBeTrue()
        ->and($result->failureCode)->toBeIn([FailureCode::Unreachable, FailureCode::Timeout])
        ->and($result->decision)->toBe(Decision::Deny)
        ->and($gate)->toBe('refused: not_backend_decision');
})->group('vm2');

it('9 — wrong token is 401 and fail-closed DENY', function () {
    $dir = sys_get_temp_dir().'/shellseek-vm2-wrong-token-'.bin2hex(random_bytes(6));
    mkdir($dir, 0700);
    file_put_contents($dir.'/token', 'wrong-'.bin2hex(random_bytes(24))); // random, never a real token
    chmod($dir.'/token', 0600);
    config(['scope_enforcer.token_file' => $dir.'/token']);

    try {
        $request = vm2Request('nmap', 'service_detection', VM2_IN_SCOPE, ['-sV', '-p', '80']);
        [$result, $ms] = vm2Validate($request);
        $gate = vm2Gate($request, $result);
        vm2Record('9 wrong token', $request, $result, 'DENY', $gate, $ms, 'random token from a temporary file');

        expect($result->isFailClosed())->toBeTrue()
            ->and($result->failureCode)->toBe(FailureCode::Unauthorized)
            ->and($gate)->toBe('refused: not_backend_decision');
    } finally {
        @unlink($dir.'/token');
        @rmdir($dir);
    }
})->group('vm2');

it('dry ALLOW — real signature verified with the real secret, NOT executed', function () {
    // tests/TestCase.php hides the real secret; this opt-in scenario uses it on purpose
    config(['scope_enforcer.signing_secret_file' => (string) env('SCOPE_ENFORCER_SIGNING_SECRET_FILE', '/home/dio/.se_signing_secret')]);

    $request = vm2Request('nmap', 'service_detection', VM2_IN_SCOPE, ['-sV', '-p', '80']);
    [$result, $ms] = vm2Validate($request);
    $gate = vm2Gate($request, $result);
    $note = $result->authorization === null ? 'no authorization'
        : 'issued_at int, ttl '.($result->authorization->expiresAt - $result->authorization->issuedAt).' s';
    vm2Record('dry ALLOW (no execution)', $request, $result, 'ALLOW', $gate, $ms, $note);

    expect($result->decision)->toBe(Decision::Allow)
        ->and($gate)->toBe('authorized (NOT executed)');
})->group('vm2')->skip(fn () => getenv('SHELLSEEK_VM2_DRY_ALLOW') !== '1', 'opt-in: SHELLSEEK_VM2_DRY_ALLOW=1');
