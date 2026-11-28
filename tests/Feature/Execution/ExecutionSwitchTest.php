<?php

use App\Models\ActivityLog;
use App\Services\Command\RequestIdGenerator;
use App\Services\Execution\ExecutionService;
use App\Services\Execution\ProcessRunner;
use App\Services\Execution\SignatureCheck;
use App\Services\Execution\SignatureVerifier;
use App\Services\ScopeEnforcer\ValidationRequest;
use App\Services\ScopeEnforcer\ValidationResult;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Sleep;

uses(RefreshDatabase::class);

/*
| Kill switch EXECUTION_ENABLED (config execution.enabled), default OFF.
| With the switch off the full flow still runs (LLM, real HMAC verification
| with the DUMMY secret, ExecutionGate) but no process is ever started.
| Ollama and VM 2 are faked; the ProcessRunner is a mock.
*/

const SW_SE = 'http://enforcer.test';

function swVector(): array
{
    return collect(signingVectors()['vectors'])->firstWhere('name', 'whois_domain_no_params');
}

/** Evaluate config/execution.php with EXECUTION_ENABLED set to $raw (null = unset). */
function swConfigWith(?string $raw): mixed
{
    $backup = [getenv('EXECUTION_ENABLED'), $_ENV['EXECUTION_ENABLED'] ?? null, $_SERVER['EXECUTION_ENABLED'] ?? null];
    try {
        if ($raw === null) {
            putenv('EXECUTION_ENABLED');
            unset($_ENV['EXECUTION_ENABLED'], $_SERVER['EXECUTION_ENABLED']);
        } else {
            putenv('EXECUTION_ENABLED='.$raw);
            $_ENV['EXECUTION_ENABLED'] = $_SERVER['EXECUTION_ENABLED'] = $raw;
        }

        return (require config_path('execution.php'))['enabled'];
    } finally {
        $backup[0] === false ? putenv('EXECUTION_ENABLED') : putenv('EXECUTION_ENABLED='.$backup[0]);
        if ($backup[1] === null) {
            unset($_ENV['EXECUTION_ENABLED']);
        } else {
            $_ENV['EXECUTION_ENABLED'] = $backup[1];
        }
        if ($backup[2] === null) {
            unset($_SERVER['EXECUTION_ENABLED']);
        } else {
            $_SERVER['EXECUTION_ENABLED'] = $backup[2];
        }
    }
}

function swRecon(string $decision = 'ALLOW'): void
{
    $v = swVector();
    Http::fake([
        '127.0.0.1:11434/*' => fn () => Http::response([
            'model' => 'deepseek-coder:6.7b',
            'message' => ['role' => 'assistant', 'content' => '{"tool":"whois","action":"domain_lookup","target":"example.com","parameters":[]}'],
            'done' => true, 'done_reason' => 'stop',
        ]),
        'enforcer.test/*' => fn (Request $r) => Http::response([
            'request_id' => $r->data()['request_id'],
            'decision' => $decision,
            'risk_level' => ['ALLOW' => 'LOW', 'WARNING' => 'MEDIUM', 'DENY' => 'HIGH'][$decision],
            'execution_allowed' => $decision === 'ALLOW',
            'reasons' => $decision === 'ALLOW' ? [] : ['policy says no'],
            'validation' => ['command_valid' => true, 'target_valid' => true, 'tool_valid' => true, 'parameters_valid' => true],
            'policy_version' => '1.0',
            'authorization' => $decision === 'ALLOW' ? [
                'issued_at' => $v['issued_at'], 'expires_at' => $v['expires_at'],
                'algorithm' => 'HMAC-SHA256', 'signature' => $v['signature'], // real backend vector signature
            ] : null,
        ]),
    ]);
}

beforeEach(function () {
    signIn();
    Carbon::setTestNow(Carbon::createFromTimestamp(signingVectors()['now']));
    Sleep::fake();

    $this->dir = sys_get_temp_dir().'/shellseek-switch-test-'.bin2hex(random_bytes(6));
    mkdir($this->dir, 0700);
    file_put_contents($this->dir.'/token', 'fake-switch-token-0123456789');
    chmod($this->dir.'/token', 0600);
    $this->secretDir = useSigningSecret(signingVectors()['secret_dummy']);
    config([
        'scope_enforcer.base_url' => SW_SE,
        'scope_enforcer.token_file' => $this->dir.'/token',
        'llm.base_url' => 'http://127.0.0.1:11434',
    ]);
    app()->instance(RequestIdGenerator::class, new class extends RequestIdGenerator
    {
        public function generate(): string
        {
            return 'REQ-001'; // request id of the backend vector
        }
    });

    $this->runner = Mockery::mock(ProcessRunner::class);
    app()->instance(ProcessRunner::class, $this->runner);
});

afterEach(function () {
    Carbon::setTestNow();
    @unlink($this->dir.'/token');
    @rmdir($this->dir);
    removeSigningSecret($this->secretDir);
});

// ----------------------------------------------------------------- config

it('is off by default in this environment', function () {
    expect(config('execution.enabled'))->toBeFalse()
        ->and(swConfigWith(null))->toBeFalse();
});

it('turns on only for the exact value true', function (string $raw, bool $expected) {
    expect(swConfigWith($raw))->toBe($expected);
})->with([
    'true' => ['true', true],
    '(true)' => ['(true)', true], // Laravel env() alias of true
    'false' => ['false', false],
    'empty' => ['', false],
    '1' => ['1', false],
    'yes' => ['yes', false],
    'on' => ['on', false],
    'TRUE with space' => ['TRUE ', false],
    'typo' => ['ture', false],
    'quoted' => ['"true "', false],
]);

it('treats any non-boolean config value as off in the service itself', function (mixed $value) {
    config(['execution.enabled' => $value]);
    app()->instance(SignatureVerifier::class, new class implements SignatureVerifier
    {
        public function verify(ValidationRequest $command, ValidationResult $result): SignatureCheck
        {
            return SignatureCheck::Valid;
        }
    });
    swRecon();
    $this->runner->shouldNotReceive('run');

    $this->followingRedirects()->post('/recon', ['instruction' => 'whois example.com'])->assertOk();
    $this->followingRedirects()->post(route('pending.execute', onlyPending()))->assertOk();

    expect(ActivityLog::sole()->outcome)->toBe('execution_disabled');
})->with(['string true' => 'true', 'int 1' => 1, 'null' => null, 'false' => false]);

// ------------------------------------------------------------ switch off

it('validates, verifies the real signature and authorizes, but never executes when off', function () {
    swRecon();
    $this->runner->shouldNotReceive('run');

    $this->followingRedirects()->post('/recon', ['instruction' => 'whois example.com'])->assertOk();
    $this->followingRedirects()->post(route('pending.execute', onlyPending()))
        ->assertOk()
        ->assertSee('Execution is disabled: the command was authorized but not run.')
        ->assertSee(ExecutionService::DISABLED_REASON);

    $log = ActivityLog::sole();
    expect($log->decision)->toBe('ALLOW')
        ->and($log->gate_refusal)->toBeNull()          // the gate authorized it (real HMAC, DUMMY secret)
        ->and($log->outcome)->toBe('execution_disabled')
        ->and($log->execution_status)->toBe('disabled')
        ->and($log->exit_code)->toBeNull()
        ->and($log->stdout)->toBeIn([null, ''])
        ->and($log->execution_reason)->toBe(ExecutionService::DISABLED_REASON);
});

it('still never executes DENY or WARNING when the switch is on', function (string $decision, string $outcome) {
    config(['execution.enabled' => true]);
    swRecon($decision);
    $this->runner->shouldNotReceive('run');

    $this->followingRedirects()->post('/recon', ['instruction' => 'whois example.com'])->assertOk();
    $this->postJson(route('pending.execute', onlyPending()))->assertForbidden(); // Execute is refused for DENY and WARNING

    expect(ActivityLog::sole()->outcome)->toBe($outcome);
})->with([['DENY', 'denied'], ['WARNING', 'warning']]);

it('executes an authorized command only when the switch is on', function () {
    config(['execution.enabled' => true]);
    swRecon();
    $this->runner->shouldReceive('run')->once()
        ->withArgs(fn (array $argv) => $argv === ['/usr/bin/whois', 'example.com'])
        ->andReturn(new App\Services\Execution\ProcessOutcome(0, 'stub', '', 5, false, false));

    $this->followingRedirects()->post('/recon', ['instruction' => 'whois example.com'])->assertOk();
    $this->followingRedirects()->post(route('pending.execute', onlyPending()))->assertOk()->assertSee('Command executed.');

    expect(ActivityLog::sole()->outcome)->toBe('executed');
});

// ------------------------------------------------------------------ pages

it('shows the switch as off on status, dashboard and settings', function () {
    Http::fake([
        'enforcer.test/health' => Http::response(['status' => 'ok']),
        '127.0.0.1:11434/api/tags' => Http::response(['models' => [['name' => 'deepseek-coder:6.7b']]]),
    ]);

    $this->get('/status?refresh=1')->assertOk()
        ->assertSee('id="switch-state">Off – nothing is executed<', false)
        ->assertSee('Execution is switched off on this machine')
        ->assertDontSee('Commands run only with a signed, unexpired ALLOW');
    $this->get('/')->assertOk()->assertSee('switched off (EXECUTION_ENABLED)');
    $this->get('/settings')->assertOk()->assertSee('Off – nothing is executed (EXECUTION_ENABLED)');
});

it('shows the switch as on when enabled', function () {
    config(['execution.enabled' => true]);
    Http::fake([
        'enforcer.test/health' => Http::response(['status' => 'ok']),
        '127.0.0.1:11434/api/tags' => Http::response(['models' => [['name' => 'deepseek-coder:6.7b']]]),
    ]);

    $this->get('/status?refresh=1')->assertOk()
        ->assertSee('id="switch-state">On (EXECUTION_ENABLED=true)<', false)
        ->assertSee('Commands run only with a signed, unexpired ALLOW');
});

it('offers "Execution disabled" as a Log filter', function () {
    $this->get('/history')->assertOk()->assertSee('Execution disabled');
});
