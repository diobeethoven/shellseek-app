<?php

use App\Services\Command\TargetCanonicalizer;
use App\Services\Execution\AuthorizedCommand;
use App\Services\Execution\CanonicalString;
use App\Services\Execution\ExecutionGate;
use App\Services\Execution\ExecutionService;
use App\Services\Execution\ExecutionStatus;
use App\Services\Execution\GateRefusal;
use App\Services\Execution\HmacSignatureVerifier;
use App\Services\Execution\ProcessOutcome;
use App\Services\Execution\ProcessRunner;
use App\Services\Execution\ProcessToolVersionProbe;
use App\Services\Execution\ToolAvailability;
use App\Services\Execution\ToolCatalog;
use App\Services\Llm\LlmService;
use App\Services\ScopeEnforcer\Authorization;
use App\Services\ScopeEnforcer\Decision;
use App\Services\ScopeEnforcer\ValidationRequest;
use App\Services\ScopeEnforcer\ValidationResult;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;

/*
| Phase 2: local actions (target sentinel "local", argv without a target), the
| tool-availability check and the audit-only version probe. The ProcessRunner
| is always a mock: no process is ever started here.
*/

const LA_NOW = 1_700_000_000;

const LOCAL_TOOLS = ['ip', 'ss', 'hostname', 'pwd', 'whoami', 'id', 'date', 'uptime', 'uname', 'df', 'free', 'ifconfig', 'arp', 'netstat', 'route'];

function laCmd(string $tool, string $action, string $target, array $parameters = []): AuthorizedCommand
{
    return new AuthorizedCommand('REQ-la-001', $tool, $action, $target, $parameters, '2.1.0', LA_NOW + 30);
}

/** A runner that records every argv it is asked to run (nothing is started). */
function laRunner(?array &$seen): ProcessRunner
{
    $runner = Mockery::mock(ProcessRunner::class);
    $runner->shouldReceive('run')->andReturnUsing(function (array $argv) use (&$seen) {
        $seen[] = $argv;

        return new ProcessOutcome(0, "tool 1.2.3\nsecond line", '', 2, false, false);
    });
    app()->instance(ProcessRunner::class, $runner);

    return $runner;
}

beforeEach(function () {
    config(['execution.enabled' => true]);
    Carbon::setTestNow(Carbon::createFromTimestamp(LA_NOW));
    $this->workdir = sys_get_temp_dir().'/shellseek-local-test-'.bin2hex(random_bytes(6));
    config(['execution.working_directory' => $this->workdir]);
    // existing, harmless binaries stand in for the catalog paths (the runner is a mock)
    foreach (['ip', 'ss', 'ping', 'whois'] as $tool) {
        config(["tools.$tool.binary" => '/usr/bin/env']);
    }
});

afterEach(function () {
    Carbon::setTestNow();
    @rmdir($this->workdir);
});

// ------------------------------------------------------------------ catalog

it('catalogues every new tool with its action, scope and a real absolute binary', function () {
    $tools = config('tools');

    foreach (LOCAL_TOOLS as $name) {
        expect($tools[$name]['action'])->toBe('local_info')
            ->and($tools[$name]['scope'])->toBe('local')
            ->and($tools[$name]['target'])->toContain('"local"')
            ->and($tools[$name]['binary'])->toStartWith('/usr/')
            ->and($tools[$name]['package'])->toBeString();
    }
    expect($tools['ping']['action'])->toBe('connectivity_check')->and($tools['ping'])->not->toHaveKey('scope')
        ->and($tools['tracepath']['action'])->toBe('trace_path')->and($tools['tracepath'])->not->toHaveKey('scope')
        ->and($tools)->not->toHaveKey('tcpdump'); // no action: always DENY on VM 2, never offered
});

it('treats everything except an explicit scope local as a network tool', function () {
    config(['tools.odd' => ['action' => 'x', 'scope' => 'locl', 'binary' => '/usr/bin/env', 'timeout' => 5]]);
    $catalog = app(ToolCatalog::class);

    expect($catalog->isLocal('odd'))->toBeFalse()
        ->and($catalog->isLocal('nope'))->toBeFalse()
        ->and($catalog->isLocal('ip'))->toBeTrue()
        ->and($catalog->argv('odd', '/b', ['-x'], 't'))->toBe(['/b', '-x', 't'])
        ->and($catalog->argv('ip', '/b', ['addr'], 'local'))->toBe(['/b', 'addr']);
});

it('puts the new tools, actions and the local target into the LLM prompt', function () {
    $prompt = app(LlmService::class)->systemPrompt();

    expect($prompt)->toContain('- ping: action "connectivity_check"; target is an IP address or a domain name.')
        ->and($prompt)->toContain('- tracepath: action "trace_path"')
        ->and($prompt)->toContain('- ip: action "local_info"; target is the word "local"')
        ->and($prompt)->toContain('- ss: action "local_info"')
        ->and($prompt)->toContain('Always include "-c"')
        ->and($prompt)->toContain('always uses "local" as its target')
        ->and($prompt)->not->toContain('package')->not->toContain('apt install')->not->toContain('scope:');
    foreach (LOCAL_TOOLS as $name) {
        expect($prompt)->toContain('- '.$name.': action "local_info"');
    }
});

it('leaves the local sentinel unchanged in the canonical target', function () {
    expect(app(TargetCanonicalizer::class)->canonicalize('local'))->toBe('local');
});

// ---------------------------------------------------------------- execution

it('runs a local tool without the target and a network tool with it', function (string $tool, string $action, string $target, array $params, array $argv) {
    $seen = [];
    laRunner($seen);

    $result = app(ExecutionService::class)->run(laCmd($tool, $action, $target, $params));

    expect($result->status)->toBe(ExecutionStatus::Completed)->and($result->argv)->toBe($argv)->and($seen)->toBe([$argv]);
})->with([
    'ip addr (local)' => ['ip', 'local_info', 'local', ['addr'], ['/usr/bin/env', 'addr']],
    'ss -t -u -l -n (local)' => ['ss', 'local_info', 'local', ['-t', '-u', '-l', '-n'], ['/usr/bin/env', '-t', '-u', '-l', '-n']],
    'ping -c 4 (network)' => ['ping', 'connectivity_check', '10.99.99.1', ['-c', '4'], ['/usr/bin/env', '-c', '4', '10.99.99.1']],
    'whois (network)' => ['whois', 'domain_lookup', 'example.com', [], ['/usr/bin/env', 'example.com']],
]);

it('refuses a local tool with any target other than local and a network tool with the local target, starting nothing', function (string $tool, string $action, string $target) {
    $seen = [];
    laRunner($seen);

    $result = app(ExecutionService::class)->run(laCmd($tool, $action, $target, []));

    expect($result->status)->toBe(ExecutionStatus::Refused)->and($seen)->toBe([]);
})->with([
    'local tool, IP' => ['ip', 'local_info', '10.99.99.1'],
    'local tool, LOCAL spelled differently' => ['ip', 'local_info', 'Local'],
    'network tool, local' => ['ping', 'connectivity_check', 'local'],
    'network tool, LOCAL' => ['whois', 'domain_lookup', 'LOCAL'],
]);

it('does not execute a tool that is not in the catalog', function () {
    $seen = [];
    laRunner($seen);

    $result = app(ExecutionService::class)->run(laCmd('tcpdump', 'capture', 'local', ['-i', 'any']));

    expect($result->status)->toBe(ExecutionStatus::Refused)->and($seen)->toBe([]);
});

// --------------------------------------------------------------------- gate

function laSigned(ValidationRequest $c, string $secret, int $issued): ValidationResult
{
    $signature = hash_hmac('sha256', CanonicalString::build($c->requestId, $c->tool, $c->action, $c->target, $c->parameters, '2.1.0', $issued, $issued + 60), $secret);

    return ValidationResult::fromBackend(
        $c->requestId, Decision::Allow, 'LOW', true, [],
        ['command_valid' => true, 'target_valid' => true, 'tool_valid' => true, 'parameters_valid' => true],
        '2.1.0', new Authorization($issued, $issued + 60, 'HMAC-SHA256', $signature),
    );
}

it('accepts a signature over the local target and refuses a target changed after authorization', function () {
    $secretDir = useSigningSecret(signingVectors()['secret_dummy']);
    Cache::flush();
    $gate = new ExecutionGate(app(HmacSignatureVerifier::class), app('config'));
    $checked = new ValidationRequest('REQ-la-gate', 'ip', 'local_info', 'local', ['addr']);
    $result = laSigned($checked, signingVectors()['secret_dummy'], LA_NOW - 5);

    // 1. the signed command with target "local" is authorized
    expect($gate->authorize($checked, $result, $checked)->isAuthorized())->toBeTrue();

    // 2. the user-visible target swapped to an IP after the check: command mismatch
    $swapped = new ValidationRequest('REQ-la-gate', 'ip', 'local_info', '10.99.99.1', ['addr']);
    expect($gate->authorize($checked, $result, $swapped)->refusal)->toBe(GateRefusal::CommandMismatch);

    // 3. even if both sides were swapped, the signature no longer matches
    Cache::flush();
    expect($gate->authorize($swapped, $result, $swapped)->refusal)->toBe(GateRefusal::SignatureInvalid);

    removeSigningSecret($secretDir);
});

// ------------------------------------------------------------- availability

it('detects a missing binary only for catalogued tools and builds the suggestion from the catalog package', function () {
    config(['tools.ping.binary' => '/nonexistent/ping', 'tools.ss.binary' => '/usr/bin/env']);
    $a = app(ToolAvailability::class);

    expect($a->isMissing('ping'))->toBeTrue()
        ->and($a->installSuggestion('ping'))->toBe('sudo apt install iputils-ping')
        ->and($a->isMissing('ss'))->toBeFalse()
        ->and($a->isMissing('not-in-catalog'))->toBeFalse()
        ->and($a->installSuggestion('not-in-catalog'))->toBeNull();
});

it('treats a relative or unreadable binary path as missing', function (string $binary) {
    config(['tools.ping.binary' => $binary]);

    expect(app(ToolAvailability::class)->isMissing('ping'))->toBeTrue();
})->with(['relative' => ['ping'], 'empty' => [''], 'directory' => ['/usr/bin'], 'missing file' => ['/usr/bin/definitely-not-here']]);

it('never calls apt, sudo or any installer from the code', function () {
    $dirs = [app_path('Services/Execution'), app_path('Services/Recon')];
    foreach ($dirs as $dir) {
        foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir)) as $file) {
            if ($file->getExtension() !== 'php') {
                continue;
            }
            $code = file_get_contents($file->getPathname());
            // the only allowed mention is the plain suggestion text built from the catalog package
            $code = str_replace("'sudo apt install '", '', $code);
            expect($code)->not->toMatch('/[\'"](sudo|apt|apt-get|dpkg)[\'"]\s*[,\]]/');
        }
    }
    expect(file_get_contents(app_path('Services/Execution/ToolAvailability.php')))->toContain("'sudo apt install '.\$package");
});

// ------------------------------------------------------------ version probe

it('probes the version with the fixed catalog arguments, without a target', function () {
    $seen = [];
    laRunner($seen);

    $version = app(ProcessToolVersionProbe::class)->probe('ip');

    expect($version)->toBe('tool 1.2.3')->and($seen)->toBe([['/usr/bin/env', '-V']]);
});

it('returns null for the version when the kill switch is off, args are missing or the run fails', function () {
    $seen = [];
    laRunner($seen);

    config(['execution.enabled' => false]);
    expect(app(ProcessToolVersionProbe::class)->probe('ip'))->toBeNull();

    config(['execution.enabled' => true]);
    expect(app(ProcessToolVersionProbe::class)->probe('tracepath'))->toBeNull() // no version_args
        ->and(app(ProcessToolVersionProbe::class)->probe('not-in-catalog'))->toBeNull();

    $failing = Mockery::mock(ProcessRunner::class);
    $failing->shouldReceive('run')->andThrow(new RuntimeException('boom'));
    expect((new ProcessToolVersionProbe($failing, app(ToolCatalog::class), app('config')))->probe('ip'))->toBeNull();

    $timedOut = Mockery::mock(ProcessRunner::class);
    $timedOut->shouldReceive('run')->andReturn(new ProcessOutcome(null, 'partial', '', 5000, true, false));
    expect((new ProcessToolVersionProbe($timedOut, app(ToolCatalog::class), app('config')))->probe('ip'))->toBeNull()
        ->and($seen)->toBe([]);
});
