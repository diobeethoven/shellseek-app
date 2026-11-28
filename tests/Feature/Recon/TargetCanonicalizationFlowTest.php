<?php

use App\Models\ActivityLog;
use App\Services\Command\RequestIdGenerator;
use App\Services\Execution\CanonicalString;
use App\Services\Execution\ProcessOutcome;
use App\Services\Execution\ProcessRunner;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Sleep;

uses(RefreshDatabase::class);

/*
| Stage 3b end to end through POST /recon with the REAL HmacSignatureVerifier
| and the DUMMY secret from docs/signing/vectors.json. The Scope Enforcer
| answer carries the backend's own signature from the "whois_domain_no_params"
| vector (request REQ-001, target example.com). Ollama and VM 2 are faked,
| the ProcessRunner is a mock: nothing real is executed.
*/

const TC_SE = 'http://enforcer.test';

function tcVector(string $name): array
{
    $v = collect(signingVectors()['vectors'])->firstWhere('name', $name);
    expect($v)->not->toBeNull();

    return $v;
}

function tcLlm(string $target): Closure
{
    return fn () => Http::response([
        'model' => 'deepseek-coder:6.7b',
        'message' => ['role' => 'assistant', 'content' => json_encode(
            ['tool' => 'whois', 'action' => 'domain_lookup', 'target' => $target, 'parameters' => []],
        )],
        'done' => true,
        'done_reason' => 'stop',
    ]);
}

function tcSe(string $decision, ?string $signature): Closure
{
    $v = tcVector('whois_domain_no_params');
    $allow = $decision === 'ALLOW';

    return fn (Request $r) => Http::response([
        'request_id' => $r->data()['request_id'],
        'decision' => $decision,
        'risk_level' => ['ALLOW' => 'LOW', 'WARNING' => 'MEDIUM', 'DENY' => 'HIGH'][$decision],
        'execution_allowed' => $allow,
        'reasons' => $allow ? [] : ['held or denied by policy'],
        'validation' => ['command_valid' => true, 'target_valid' => true, 'tool_valid' => true, 'parameters_valid' => true],
        'policy_version' => $v['input']['policy_version'],
        'authorization' => $allow ? [
            'issued_at' => $v['issued_at'], 'expires_at' => $v['expires_at'],
            'algorithm' => 'HMAC-SHA256', 'signature' => $signature,
        ] : null,
    ]);
}

function tcSent(): array
{
    return Http::recorded(fn (Request $r) => str_starts_with($r->url(), TC_SE))->map(fn ($p) => $p[0]->data())->values()->all();
}

beforeEach(function () {
    config(['execution.enabled' => true]); // these tests cover the switch-on path
    signIn();
    $data = signingVectors();
    Carbon::setTestNow(Carbon::createFromTimestamp($data['now']));
    Sleep::fake();

    $this->dir = sys_get_temp_dir().'/shellseek-tc-test-'.bin2hex(random_bytes(6));
    mkdir($this->dir, 0700);
    file_put_contents($this->dir.'/token', 'fake-recon-token-0123456789');
    chmod($this->dir.'/token', 0600);
    $this->secretDir = useSigningSecret($data['secret_dummy']);
    config([
        'scope_enforcer.base_url' => TC_SE,
        'scope_enforcer.token_file' => $this->dir.'/token',
        'llm.base_url' => 'http://127.0.0.1:11434',
    ]);

    // request_id of the backend vector, so its real signature applies
    app()->instance(RequestIdGenerator::class, new class extends RequestIdGenerator
    {
        public function generate(): string
        {
            return 'REQ-001';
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

it('sends, verifies and executes the canonical target example.com for Example.COM', function () {
    $signature = tcVector('whois_domain_no_params')['signature'];
    Http::fake(['127.0.0.1:11434/*' => tcLlm('Example.COM'), 'enforcer.test/*' => tcSe('ALLOW', $signature)]);
    $this->runner->shouldReceive('run')->once()
        ->withArgs(fn (array $argv) => $argv === ['/usr/bin/whois', 'example.com'])
        ->andReturn(new ProcessOutcome(0, 'Domain Name: EXAMPLE.COM (stub)', '', 12, false, false));

    $this->followingRedirects()->post('/recon', ['instruction' => 'whois Example.COM'])->assertOk();
    $this->followingRedirects()->post(route('pending.execute', onlyPending()))
        ->assertOk()
        ->assertSee('Command executed.')
        ->assertSee('Target as written')
        ->assertSee('Example.COM');

    $sent = tcSent();
    expect($sent)->toHaveCount(1)
        ->and($sent[0]['target'])->toBe('example.com')
        ->and($sent[0]['request_id'])->toBe('REQ-001')
        ->and(array_keys($sent[0]))->toBe(['request_id', 'tool', 'action', 'target', 'parameters', 'requested_by']);

    $log = ActivityLog::sole();
    expect($log->outcome)->toBe('executed')
        ->and($log->target)->toBe('example.com')
        ->and($log->target_original)->toBe('Example.COM')
        ->and($log->argv)->toBe(['/usr/bin/whois', 'example.com']);
});

it('refuses an ALLOW whose signature was made for another target', function (Closure $sign) {
    $signature = $sign();
    Http::fake(['127.0.0.1:11434/*' => tcLlm('Example.COM'), 'enforcer.test/*' => tcSe('ALLOW', $signature)]);
    $this->runner->shouldNotReceive('run');

    $this->followingRedirects()->post('/recon', ['instruction' => 'whois Example.COM'])->assertOk();
    $this->followingRedirects()->post(route('pending.execute', onlyPending()))->assertOk();

    $log = ActivityLog::sole();
    expect($log->decision)->toBe('ALLOW')
        ->and($log->outcome)->toBe('gate_refused')
        ->and($log->gate_refusal)->toBe('signature_invalid')
        ->and($log->execution_status)->toBeNull();
})->with([
    // same request, DUMMY secret, but signed over a different target string
    'signed over the raw Example.COM' => [fn () => tcSignWhois('Example.COM')],
    'signed over another domain' => [fn () => tcSignWhois('example.org')],
    // a genuine backend vector signature for a different command
    'backend vector nmap_basic' => [fn () => tcVector('nmap_basic')['signature']],
]);

function tcSignWhois(string $target): string
{
    $v = tcVector('whois_domain_no_params');
    $message = CanonicalString::build('REQ-001', 'whois', 'domain_lookup', $target, [], '1.0', $v['issued_at'], $v['expires_at']);

    return hash_hmac('sha256', $message, signingVectors()['secret_dummy']);
}

it('needs canonicalization: the backend signature over example.com differs from one over Example.COM', function () {
    expect(tcSignWhois('example.com'))->toBe(tcVector('whois_domain_no_params')['signature'])
        ->and(tcSignWhois('Example.COM'))->not->toBe(tcVector('whois_domain_no_params')['signature']);
});

it('keeps unrecognised targets as written and lets the backend decide', function () {
    Http::fake(['127.0.0.1:11434/*' => tcLlm('192.168.001.010'), 'enforcer.test/*' => tcSe('DENY', null)]);
    $this->runner->shouldNotReceive('run');

    $this->followingRedirects()->post('/recon', ['instruction' => 'whois 192.168.001.010'])->assertOk()->assertSee('DENY');

    expect(tcSent()[0]['target'])->toBe('192.168.001.010')
        ->and(ActivityLog::sole()->target_original)->toBe('192.168.001.010');
});

it('never executes WARNING or DENY even with a valid HMAC verifier', function (string $decision, string $outcome) {
    Http::fake(['127.0.0.1:11434/*' => tcLlm('Example.COM'), 'enforcer.test/*' => tcSe($decision, null)]);
    $this->runner->shouldNotReceive('run');

    $this->followingRedirects()->post('/recon', ['instruction' => 'whois Example.COM'])->assertOk();
    $this->postJson(route('pending.execute', onlyPending()))->assertForbidden();

    expect(ActivityLog::sole()->outcome)->toBe($outcome)
        ->and(tcSent()[0]['target'])->toBe('example.com');
})->with([['WARNING', 'warning'], ['DENY', 'denied']]);
