<?php

use App\Models\ActivityLog;
use App\Models\PendingAction;
use App\Models\User;
use App\Services\Command\RequestIdGenerator;
use App\Services\Execution\ProcessOutcome;
use App\Services\Execution\ProcessRunner;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Sleep;

uses(RefreshDatabase::class);

/*
| Confirmation flow: prepare (POST /recon) never executes; the user then chooses
| Execute / Edit / Cancel on a pending action. HTTP (Ollama, Scope Enforcer) is
| faked and the ProcessRunner is a counting stub, so no process ever starts.
| The real HMAC verifier is used with the DUMMY secret of docs/signing/vectors.json.
*/

const CF_SE = 'http://enforcer.test';

function cfVector(): array
{
    return collect(signingVectors()['vectors'])->firstWhere('name', 'whois_domain_no_params');
}

/**
 * @param  array<string, mixed>  $extra  merged into every Scope Enforcer answer
 * @param  array<int, array<string, mixed>>  $perCall  overrides for the 1st, 2nd... validation
 */
function cfFake(string $decision = 'ALLOW', array $extra = [], array $perCall = [], string $llmTarget = 'example.com'): void
{
    $v = cfVector();
    $i = 0;
    Http::fake([
        '127.0.0.1:11434/*' => fn () => Http::response([
            'model' => 'deepseek-coder:6.7b',
            'message' => ['role' => 'assistant', 'content' => json_encode(['tool' => 'whois', 'action' => 'domain_lookup', 'target' => $llmTarget, 'parameters' => []])],
            'done' => true, 'done_reason' => 'stop',
        ]),
        'enforcer.test/*' => function (Request $r) use ($decision, $extra, $perCall, $v, &$i) {
            $call = $perCall[$i++] ?? [];
            $d = $call['decision'] ?? $decision;
            unset($call['decision']);

            return Http::response(array_replace([
                'request_id' => $r->data()['request_id'],
                'decision' => $d,
                'risk_level' => ['ALLOW' => 'LOW', 'WARNING' => 'MEDIUM', 'DENY' => 'HIGH'][$d],
                'execution_allowed' => $d === 'ALLOW',
                'reasons' => $d === 'ALLOW' ? [] : ['policy says no'],
                'validation' => ['command_valid' => true, 'target_valid' => true, 'tool_valid' => true, 'parameters_valid' => true],
                'policy_version' => '1.0',
                'authorization' => $d === 'ALLOW' ? [
                    'issued_at' => $v['issued_at'], 'expires_at' => $v['expires_at'], 'algorithm' => 'HMAC-SHA256', 'signature' => $v['signature'],
                ] : null,
            ], $extra, $call));
        },
    ]);
}

/** Request ids REQ-001, REQ-002, ... so that the real backend vector signature (REQ-001) fits only the first command. */
function cfSequentialIds(): void
{
    app()->instance(RequestIdGenerator::class, new class extends RequestIdGenerator
    {
        private int $n = 0;

        public function generate(): string
        {
            return sprintf('REQ-%03d', ++$this->n);
        }
    });
}

function cfSeBodies(): array
{
    return Http::recorded(fn (Request $r) => str_starts_with($r->url(), CF_SE))->map(fn ($pair) => $pair[0]->data())->values()->all();
}

beforeEach(function () {
    config(['execution.enabled' => true]);
    $this->user = signIn();
    Carbon::setTestNow(Carbon::createFromTimestamp(signingVectors()['now']));
    Sleep::fake();
    cfSequentialIds();

    $this->dir = sys_get_temp_dir().'/shellseek-confirm-test-'.bin2hex(random_bytes(6));
    mkdir($this->dir, 0700);
    file_put_contents($this->dir.'/token', 'fake-confirm-token-0123456789');
    chmod($this->dir.'/token', 0600);
    $this->secretDir = useSigningSecret(signingVectors()['secret_dummy']);
    config([
        'scope_enforcer.base_url' => CF_SE,
        'scope_enforcer.token_file' => $this->dir.'/token',
        'llm.base_url' => 'http://127.0.0.1:11434',
    ]);

    $this->calls = 0;
    $this->runner = Mockery::mock(ProcessRunner::class);
    $this->runner->shouldReceive('run')->andReturnUsing(function () {
        $this->calls++;

        return new ProcessOutcome(0, 'stub output', '', 3, false, false);
    });
    app()->instance(ProcessRunner::class, $this->runner);
});

afterEach(function () {
    Carbon::setTestNow();
    @unlink($this->dir.'/token');
    @rmdir($this->dir);
    removeSigningSecret($this->secretDir);
});

const CF_INSTRUCTION = 'whois example.com';

// ------------------------------------------------------------------ prepare

it('prepare stores a pending ALLOW with the full contract and runs nothing', function () {
    cfFake('ALLOW', ['reason_details' => [], 'checks' => [['code' => 'TOOL_ALLOWED', 'field' => 'tool', 'message' => 'Tool is allowed.']]]);

    $r = $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();

    expect($this->calls)->toBe(0);
    $r->assertJsonPath('status', 'awaiting_confirmation')
        ->assertJsonPath('decision', 'ALLOW')
        ->assertJsonPath('risk_level', 'LOW')
        ->assertJsonPath('allowed_actions', ['execute', 'edit', 'cancel'])
        ->assertJsonPath('command.argv', ['/usr/bin/whois', 'example.com'])
        ->assertJsonPath('command.line', '/usr/bin/whois example.com')
        ->assertJsonPath('command.tool', 'whois')
        ->assertJsonPath('policy_version', '1.0')
        ->assertJsonPath('checks.0.code', 'TOOL_ALLOWED')
        ->assertJsonPath('pending_status', 'pending');
    expect($r->json('pending_id'))->toBe(PendingAction::sole()->id)
        ->and($r->json('expires_at_unix'))->toBe(cfVector()['expires_at'])
        ->and($r->json())->toHaveKeys(['reasons', 'reason_details', 'checks', 'expires_at', 'allowed_actions', 'policy_version', 'command', 'decision', 'risk_level', 'pending_id']);

    $log = ActivityLog::sole();
    expect($log->outcome)->toBe('awaiting_confirmation')->and($log->user_id)->toBe($this->user->id);
});

it('never sends the authorization or its signature to the browser', function () {
    cfFake();

    $body = $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk()->getContent();
    $pending = PendingAction::sole();

    expect($body)->not->toContain(cfVector()['signature'])->not->toContain('authorization')->not->toContain('HMAC')
        ->and(json_encode($pending->toArray()))->not->toContain(cfVector()['signature']);

    $page = $this->get('/recon/'.$pending->activity_log_id)->assertOk()->getContent();
    expect($page)->not->toContain(cfVector()['signature'])
        ->and($this->getJson(route('pending.show', $pending))->assertOk()->getContent())->not->toContain(cfVector()['signature']);
});

it('shows the Execute, Edit and Cancel controls for ALLOW only with Edit and Cancel for DENY and WARNING', function (string $decision, array $buttons, array $absent) {
    cfFake($decision);
    $this->post('/recon', ['instruction' => CF_INSTRUCTION]);

    $html = $this->get('/recon/'.ActivityLog::sole()->id)->assertOk()->getContent();
    foreach ($buttons as $b) {
        expect($html)->toContain($b);
    }
    foreach ($absent as $b) {
        expect($html)->not->toContain($b);
    }
})->with([
    'ALLOW' => ['ALLOW', ['pending/', '/execute', '/edit', '/cancel'], []],
    'DENY' => ['DENY', ['/edit', '/cancel'], ['/execute']],
    'WARNING' => ['WARNING', ['/edit', '/cancel'], ['/execute']],
]);

// ------------------------------------------------------------------ execute

it('runs nothing before Execute, once after it, and never twice', function () {
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $pending = PendingAction::sole();
    expect($this->calls)->toBe(0);

    $first = $this->postJson(route('pending.execute', $pending))->assertOk();
    $first->assertJsonPath('status', 'executed')->assertJsonPath('result.stdout', 'stub output')->assertJsonPath('allowed_actions', []);
    expect($this->calls)->toBe(1)->and($pending->refresh()->status)->toBe('executed');

    $this->postJson(route('pending.execute', $pending))->assertStatus(409)->assertJsonPath('status', 'not_pending');
    $this->postJson(route('pending.execute', $pending))->assertStatus(409);
    expect($this->calls)->toBe(1);
});

it('keeps the single-use rule at the gate even if the pending row is reset', function () {
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $pending = PendingAction::sole();
    $this->postJson(route('pending.execute', $pending))->assertOk();

    // simulate a tampered/reset row: the ExecutionGate still refuses the used request_id
    PendingAction::query()->update(['status' => 'pending']);
    $this->postJson(route('pending.execute', $pending))->assertStatus(409)->assertJsonPath('status', 'gate_refused');
    expect($this->calls)->toBe(1)->and(ActivityLog::sole()->gate_refusal)->toBe('replayed');
});

it('refuses Execute for DENY and WARNING', function (string $decision) {
    cfFake($decision);
    $r = $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $r->assertJsonPath('decision', $decision)->assertJsonPath('allowed_actions', ['edit', 'cancel']);

    $this->postJson(route('pending.execute', PendingAction::sole()))->assertForbidden()->assertJsonPath('status', 'execution_not_permitted');
    expect($this->calls)->toBe(0)->and(PendingAction::sole()->status)->toBe('pending');
})->with(['DENY', 'WARNING']);

it('never executes when the signature is wrong', function () {
    cfFake('ALLOW', ['authorization' => ['issued_at' => cfVector()['issued_at'], 'expires_at' => cfVector()['expires_at'], 'algorithm' => 'HMAC-SHA256', 'signature' => str_repeat('ab', 32)]]);
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();

    $this->postJson(route('pending.execute', PendingAction::sole()))->assertStatus(409)->assertJsonPath('status', 'gate_refused');
    expect($this->calls)->toBe(0)
        ->and(PendingAction::sole()->status)->toBe('refused')
        ->and(ActivityLog::sole()->gate_refusal)->toBe('signature_invalid');
});

it('does not execute when the stored command was changed in the database', function () {
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $pending = PendingAction::sole();
    $pending->forceFill(['target' => 'example.org'])->save();

    $this->postJson(route('pending.execute', $pending))->assertStatus(409);
    expect($this->calls)->toBe(0)->and(ActivityLog::sole()->gate_refusal)->toBe('signature_invalid');
});

it('does not execute when the history record of the action is gone', function () {
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $pending = PendingAction::sole();
    ActivityLog::query()->delete();

    $this->postJson(route('pending.execute', $pending))->assertStatus(409)->assertJsonPath('status', 'history_missing');
    expect($this->calls)->toBe(0);
});

// ----------------------------------------------------------------- ownership / CSRF

it('lets only the owner execute, edit, cancel or read an action', function () {
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $pending = PendingAction::sole();

    $this->actingAs(User::factory()->create());
    $this->postJson(route('pending.execute', $pending))->assertNotFound();
    $this->postJson(route('pending.edit', $pending), ['target' => 'example.org', 'parameters' => []])->assertNotFound();
    $this->postJson(route('pending.cancel', $pending))->assertNotFound();
    $this->getJson(route('pending.show', $pending))->assertNotFound();

    expect($this->calls)->toBe(0)->and($pending->refresh()->status)->toBe('pending')->and(Http::recorded(fn (Request $r) => str_starts_with($r->url(), CF_SE))->count())->toBe(1);

    // an ownerless action is nobody's
    $pending->forceFill(['user_id' => null])->save();
    $this->actingAs($this->user)->postJson(route('pending.execute', $pending))->assertNotFound();
    expect($this->calls)->toBe(0);
});

it('rejects Execute, Edit and Cancel without a CSRF token', function () {
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $pending = PendingAction::sole();

    // unit tests normally skip CSRF; force the real check
    app()->bind(ValidateCsrfToken::class, fn ($app) => new class($app, $app['encrypter']) extends ValidateCsrfToken
    {
        protected function runningUnitTests()
        {
            return false;
        }
    });

    $this->post(route('pending.execute', $pending))->assertStatus(419);
    $this->post(route('pending.edit', $pending), ['target' => 'example.org', 'parameters' => []])->assertStatus(419);
    $this->post(route('pending.cancel', $pending))->assertStatus(419);

    expect($this->calls)->toBe(0)->and($pending->refresh()->status)->toBe('pending');
});

// ------------------------------------------------------------------ expiry

it('does not execute an expired authorization: it validates again and waits for a new confirmation', function () {
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $old = PendingAction::sole();

    Carbon::setTestNow(Carbon::createFromTimestamp(cfVector()['expires_at'] + 5)); // > 60 s later
    // the second validation gets a fresh (still signed-for-REQ-001 is wrong) answer: only the flow matters here
    $r = $this->postJson(route('pending.execute', $old))->assertOk();

    $r->assertJsonPath('status', 'reauthorization_required')->assertJsonPath('previous_pending_id', $old->id);
    expect($this->calls)->toBe(0)
        ->and($old->refresh()->status)->toBe('expired')
        ->and($r->json('pending_id'))->not->toBe($old->id)
        ->and(cfSeBodies())->toHaveCount(2)
        ->and(cfSeBodies()[1]['request_id'])->not->toBe(cfSeBodies()[0]['request_id']);

    $new = PendingAction::find($r->json('pending_id'));
    expect($new->parent_id)->toBe($old->id)->and($new->status)->toBe('pending')
        ->and(ActivityLog::find($old->activity_log_id)->outcome)->toBe('expired')
        ->and(ActivityLog::find($new->activity_log_id)->confirmation)->toBe('revalidated');

    $this->postJson(route('pending.execute', $old))->assertStatus(409);
    expect($this->calls)->toBe(0);
});

// -------------------------------------------------------------------- edit

it('validates an edit again under a new request id and supersedes the old action', function () {
    cfFake('ALLOW', [], [1 => ['decision' => 'DENY']]);
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $old = PendingAction::sole();

    $r = $this->postJson(route('pending.edit', $old), ['target' => '8.8.8.8', 'parameters' => []])->assertOk();

    $r->assertJsonPath('status', 'edited')->assertJsonPath('decision', 'DENY')->assertJsonPath('allowed_actions', ['edit', 'cancel'])
        ->assertJsonPath('command.target', '8.8.8.8')->assertJsonPath('command.tool', 'whois')->assertJsonPath('previous_pending_id', $old->id);
    $sent = cfSeBodies();
    expect($sent)->toHaveCount(2)
        ->and($sent[1]['request_id'])->not->toBe($sent[0]['request_id'])
        ->and($sent[1]['target'])->toBe('8.8.8.8')
        ->and($sent[1]['tool'])->toBe('whois')
        ->and($sent[1]['requested_by'])->toBe('laravel-app')
        ->and(array_keys($sent[1]))->toBe(['request_id', 'tool', 'action', 'target', 'parameters', 'requested_by']);

    expect($old->refresh()->status)->toBe('superseded')
        ->and(ActivityLog::find($old->activity_log_id)->outcome)->toBe('superseded')
        ->and(ActivityLog::find($old->activity_log_id)->confirmation)->toBe('superseded');
    $new = PendingAction::find($r->json('pending_id'));
    expect($new->parent_id)->toBe($old->id)->and(ActivityLog::find($new->activity_log_id)->confirmation)->toBe('edited');

    // the superseded action can no longer run, the DENY one never
    $this->postJson(route('pending.execute', $old))->assertStatus(409);
    $this->postJson(route('pending.execute', $new))->assertForbidden();
    expect($this->calls)->toBe(0);
});

it('explains an edit in plain words: decision, what changed, which profile and why', function () {
    cfFake('ALLOW', [], [1 => [
        'decision' => 'DENY', 'profile_id' => 'standard-2', 'policy_version' => '2.3.2',
        'reasons' => ['target not allowed'],
        'reason_details' => [['code' => 'TARGET_OUT_OF_SCOPE', 'severity' => 'error', 'message' => 'x']],
    ]]);
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $old = PendingAction::sole();

    $message = $this->postJson(route('pending.edit', $old), ['target' => '8.8.8.8', 'parameters' => []])->assertOk()->json('message');

    expect($message)->toContain('validated again: DENY')
        ->toContain('Nothing was executed')
        ->toContain('Changed: target '.$old->target.' → 8.8.8.8')
        ->toContain('Scope Enforcer profile standard-2 (policy 2.3.2)')
        ->toContain('Reason: The target is outside the list of allowed targets.');
});

it('shows the Scope Enforcer profile on every Log entry and on the confirmation card', function () {
    cfFake('ALLOW', ['profile_id' => 'standard-2', 'policy_version' => '2.3.2']);
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();

    $this->get(route('history.index'))->assertOk()
        ->assertSee('Scope Enforcer profile:', false)->assertSee('standard-2')->assertSee('2.3.2');

    $log = ActivityLog::query()->latest('id')->first();
    $log->forceFill(['profile_id' => null, 'policy_version' => null])->save();
    $this->get(route('history.index'))->assertOk()->assertSee('not reported');
});

it('cannot use the old signature for an edited command', function () {
    // the backend vector signature is bound to REQ-001 / whois / example.com; the edit gets REQ-002 and the same signature back
    cfFake('ALLOW');
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $old = PendingAction::sole();

    $r = $this->postJson(route('pending.edit', $old), ['target' => 'example.org', 'parameters' => []])->assertOk()->assertJsonPath('decision', 'ALLOW');
    $new = PendingAction::find($r->json('pending_id'));

    $this->postJson(route('pending.execute', $new))->assertStatus(409)->assertJsonPath('status', 'gate_refused');
    expect($this->calls)->toBe(0)->and(ActivityLog::find($new->activity_log_id)->gate_refusal)->toBe('signature_invalid');
});

it('lets an ALLOW edit be confirmed and executed only after its own validation', function () {
    cfFake('ALLOW');
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $old = PendingAction::sole();

    // edit to the very same command: new request id => the REQ-001 signature does not cover it => refused at the gate
    $r = $this->postJson(route('pending.edit', $old), ['target' => 'example.com', 'parameters' => []])->assertOk();
    $this->postJson(route('pending.execute', $r->json('pending_id')))->assertStatus(409);
    expect($this->calls)->toBe(0);
});

it('validates edit input (structure and contract limits) and rejects tool and action', function (array $body) {
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $pending = PendingAction::sole();

    $this->postJson(route('pending.edit', $pending), $body)->assertStatus(422);
    expect($pending->refresh()->status)->toBe('pending')->and(cfSeBodies())->toHaveCount(1);
})->with([
    'no target' => [['parameters' => []]],
    'no parameters' => [['target' => 'example.com']],
    'target too long' => [['target' => str_repeat('a', 254), 'parameters' => []]],
    'too many parameters' => [['target' => 'example.com', 'parameters' => array_fill(0, 21, '-x')]],
    'parameter too long' => [['target' => 'example.com', 'parameters' => [str_repeat('a', 129)]]],
    'parameter not a string' => [['target' => 'example.com', 'parameters' => [['-x']]]],
    'parameters not a list' => [['target' => 'example.com', 'parameters' => ['a' => '-x']]],
    'tool is not editable' => [['target' => 'example.com', 'parameters' => [], 'tool' => 'nmap']],
    'action is not editable' => [['target' => 'example.com', 'parameters' => [], 'action' => 'port_scan']],
]);

it('accepts the plain HTML edit form (one parameter per line)', function () {
    cfFake('ALLOW', [], [1 => ['decision' => 'WARNING']]);
    $this->post('/recon', ['instruction' => CF_INSTRUCTION]);
    $old = PendingAction::sole();

    $this->post(route('pending.edit', $old), ['target' => 'example.com', 'parameters_text' => "-sV\n-p\n80\n"])->assertRedirect();

    expect(cfSeBodies()[1]['parameters'])->toBe(['-sV', '-p', '80']);
});

it('cannot edit an action that was already handled', function () {
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $pending = PendingAction::sole();
    $this->postJson(route('pending.cancel', $pending))->assertOk();

    $this->postJson(route('pending.edit', $pending), ['target' => 'example.org', 'parameters' => []])->assertStatus(409);
    expect(cfSeBodies())->toHaveCount(1);
});

// ------------------------------------------------------------------ cancel

it('cancel runs nothing, records it and blocks a later Execute', function () {
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $pending = PendingAction::sole();

    $this->postJson(route('pending.cancel', $pending))->assertOk()->assertJsonPath('status', 'cancelled')->assertJsonPath('allowed_actions', []);
    $this->postJson(route('pending.execute', $pending))->assertStatus(409);

    $log = ActivityLog::sole();
    expect($this->calls)->toBe(0)
        ->and($pending->refresh()->status)->toBe('cancelled')
        ->and($log->outcome)->toBe('cancelled')
        ->and($log->confirmation)->toBe('cancelled')
        ->and($log->confirmed_at)->not->toBeNull();
});

// ------------------------------------------------------------ fail-closed

it('never offers Execute when the Scope Enforcer cannot be used', function (Closure $se) {
    Http::fake([
        '127.0.0.1:11434/*' => fn () => Http::response([
            'model' => 'm', 'message' => ['role' => 'assistant', 'content' => '{"tool":"whois","action":"domain_lookup","target":"example.com","parameters":[]}'],
            'done' => true, 'done_reason' => 'stop',
        ]),
        'enforcer.test/*' => $se,
    ]);

    $r = $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $r->assertJsonPath('status', 'fail_closed')->assertJsonPath('decision', 'DENY')->assertJsonPath('fail_closed', true)
        ->assertJsonPath('allowed_actions', ['edit', 'cancel']);

    $this->postJson(route('pending.execute', PendingAction::sole()))->assertForbidden();
    expect($this->calls)->toBe(0);
})->with([
    'unreachable' => [fn () => throw new ConnectionException('refused')],
    'not json' => [fn () => Http::response('<html>', 200)],
    'http 500' => [fn () => Http::response('', 500)],
    'bad schema' => [fn (Request $r) => Http::response(['request_id' => $r->data()['request_id'], 'decision' => 'ALLOW'])],
    'wrong request id' => [fn () => Http::response(['request_id' => 'REQ-999', 'decision' => 'ALLOW'])],
]);

it('stores no executable action when the LLM or the parser fails', function () {
    Http::fake(['127.0.0.1:11434/*' => fn () => Http::response('', 500)]);

    $r = $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();

    $r->assertJsonPath('allowed_actions', [])->assertJsonPath('pending_id', null)->assertJsonPath('command', null);
    expect(PendingAction::count())->toBe(0)->and($this->calls)->toBe(0);
});

// ------------------------------------------------------- display-only fields

it('accepts an older backend answer without reason_details and checks and never invents reasons', function () {
    cfFake('ALLOW'); // old backend: neither field
    $old = $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $old->assertJsonPath('decision', 'ALLOW')->assertJsonPath('reasons', [])->assertJsonPath('reason_details', [])->assertJsonPath('checks', [])
        ->assertJsonPath('reason_notice', 'No detailed reasons from the Scope Enforcer.');
});

it('accepts a backend answer with reason_details and keeps the old reasons', function () {
    cfFake('DENY', ['reason_details' => [['code' => 'TARGET_OUT_OF_SCOPE', 'severity' => 'violation', 'field' => 'target', 'message' => 'Target is outside the allowed list.']]]);
    $new = $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $new->assertJsonPath('reason_details.0.code', 'TARGET_OUT_OF_SCOPE')->assertJsonPath('reasons', ['policy says no'])->assertJsonPath('reason_notice', null);
});

it('ignores malformed reason_details and checks without changing the decision', function (mixed $junk) {
    cfFake('ALLOW', ['reason_details' => $junk, 'checks' => $junk]);

    $r = $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();

    $r->assertJsonPath('decision', 'ALLOW')->assertJsonPath('allowed_actions', ['execute', 'edit', 'cancel']);
    $this->postJson(route('pending.execute', PendingAction::sole()))->assertOk();
    expect($this->calls)->toBe(1);
})->with(['a string' => 'nonsense', 'an object' => [['a' => 'b']], 'wrong item types' => [[1, null, ['code' => 5]]]]);

it('does not let reason_details influence the decision', function () {
    cfFake('DENY', ['reason_details' => [], 'checks' => [['code' => 'TOOL_ALLOWED', 'message' => 'x']]]);

    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk()->assertJsonPath('allowed_actions', ['edit', 'cancel']);
    $this->postJson(route('pending.execute', PendingAction::sole()))->assertForbidden();
    expect($this->calls)->toBe(0);
});

// ------------------------------------------------------------- concurrency

it('lets exactly one of several claims win', function () {
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $a = PendingAction::sole();
    $b = PendingAction::find($a->id);

    expect($a->claim(App\Enums\PendingStatus::Executed))->toBeTrue()
        ->and($b->claim(App\Enums\PendingStatus::Cancelled))->toBeFalse()
        ->and($b->refresh()->status)->toBe('executed');
});

// ------------------------------------------------------- missing tool (phase 2)

it('lets Execute run anyway for a missing binary: no process starts, the result is "command not found" with the reason', function () {
    config(['tools.whois.binary' => '/nonexistent/whois']);
    cfFake();
    $r = $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();

    // the install is switched off by default, so only the suggestion text and "run anyway" are offered
    $r->assertJsonPath('allowed_actions', ['execute', 'edit', 'cancel'])
        ->assertJsonPath('tool_not_installed.tool', 'whois')
        ->assertJsonPath('tool_not_installed.package', 'whois')
        ->assertJsonPath('tool_not_installed.can_install', false)
        ->assertJsonPath('tool_not_installed.install_suggestion', 'sudo apt install whois');

    $pending = onlyPending();
    $this->postJson(route('pending.execute', $pending))
        ->assertOk()->assertJsonPath('status', 'execution_not_completed')
        ->assertJsonPath('result.exit_code', 127)
        ->assertJsonPath('result.execution_status', 'not_installed')
        ->assertJsonPath('result.stderr', 'whois: command not found');

    $log = ActivityLog::sole();
    expect($this->calls)->toBe(0)
        ->and($pending->refresh()->status)->toBe('executed')
        ->and($log->outcome)->toBe('tool_not_installed')
        ->and($log->execution_reason)->toContain('not installed on this machine')->toContain('Parrot OS')->toContain('/nonexistent/whois')->toContain('sudo apt install whois');
});

it('still passes the ExecutionGate before "command not found": a changed command is refused, never reported as not installed', function () {
    config(['tools.whois.binary' => '/nonexistent/whois']);
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $pending = onlyPending();
    $pending->forceFill(['target' => 'evil.example'])->save(); // not the command the Scope Enforcer signed

    $this->postJson(route('pending.execute', $pending))->assertStatus(409)->assertJsonPath('status', 'gate_refused');

    expect($this->calls)->toBe(0)->and(ActivityLog::sole()->outcome)->not->toBe('tool_not_installed');
});

it('never offers Run anyway or Install for a DENY with a missing binary', function () {
    config(['tools.whois.binary' => '/nonexistent/whois', 'tool_install.enabled' => true]);
    cfFake('DENY');
    $r = $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk()->assertJsonPath('allowed_actions', ['edit', 'cancel']);
    $pending = onlyPending();

    $this->postJson(route('pending.install', $pending), ['run' => 1])->assertStatus(403)->assertJsonPath('status', 'install_not_permitted');
    $this->postJson(route('pending.execute', $pending))->assertStatus(403);

    expect($this->calls)->toBe(0)->and($pending->refresh()->status)->toBe('pending');
});

it('shows the install suggestion as text on the page, with Run anyway and without a normal Execute shortcut', function () {
    config(['tools.whois.binary' => '/nonexistent/whois']);
    cfFake();
    $this->post('/recon', ['instruction' => CF_INSTRUCTION]);

    $html = $this->get('/recon/'.ActivityLog::sole()->id)->assertOk()->getContent();

    expect($html)->toContain('data-tool-not-installed')->toContain('sudo apt install whois')->toContain('Run anyway')
        ->and($html)->not->toContain('data-install')->not->toContain('/install');
});

it('gives a missing tool an install suggestion for ALLOW and WARNING only, never for DENY or an uncatalogued tool', function (string $decision, bool $catalogued, ?string $suggestion) {
    config(['tools.whois.binary' => '/nonexistent/whois']);
    if (! $catalogued) {
        config(['tools.whois' => null]);
    }
    cfFake($decision);

    $r = $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk()->assertJsonPath('decision', $decision);

    expect($r->json('tool_not_installed.install_suggestion'))->toBe($suggestion)
        ->and($r->json('tool_not_installed') === null)->toBe($suggestion === null);
    if ($suggestion === null) {
        expect($r->getContent())->not->toContain('apt install');
    }
})->with([
    'ALLOW, catalogued' => ['ALLOW', true, 'sudo apt install whois'],
    'WARNING, catalogued' => ['WARNING', true, 'sudo apt install whois'],
    'DENY, catalogued' => ['DENY', true, null],
    'ALLOW, uncatalogued' => ['ALLOW', false, null],
]);

it('never runs an uncatalogued tool even when the backend allowed it', function () {
    config(['tools.whois' => null]);
    cfFake('ALLOW');
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])
        ->assertJsonPath('allowed_actions', ['execute', 'edit', 'cancel']);

    $this->postJson(route('pending.execute', onlyPending()));

    expect($this->calls)->toBe(0);
});

it('never builds an install suggestion from a package name that is not a plain package name', function (string $package) {
    config(['tools.whois.binary' => '/nonexistent/whois', 'tools.whois.package' => $package]);
    cfFake();

    $r = $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();

    expect($r->json('tool_not_installed.install_suggestion'))->toBeNull()
        ->and($r->json('tool_not_installed.package'))->toBeNull()
        ->and($r->getContent())->not->toContain('apt install');
})->with(['semicolon' => ['whois; rm -rf /'], 'space' => ['a b'], 'dash first' => ['-y'], 'empty' => ['']]);

it('stores the tool version after a run and never probes when nothing was started', function (bool $enabled, ?string $expected, int $probes) {
    $probe = new class implements App\Services\Execution\ToolVersionProbe
    {
        public int $calls = 0;

        public function probe(string $tool): ?string
        {
            $this->calls++;

            return 'whois test-version';
        }
    };
    app()->instance(App\Services\Execution\ToolVersionProbe::class, $probe);
    config(['tools.whois.binary' => '/usr/bin/env', 'execution.enabled' => $enabled]);
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();

    $this->postJson(route('pending.execute', onlyPending()))->assertOk();

    expect(ActivityLog::sole()->tool_version)->toBe($expected)->and($probe->calls)->toBe($probes);
})->with([
    'kill switch on' => [true, 'whois test-version', 1],
    'kill switch off' => [false, null, 0],
]);

it('shows "command not found" with the reason after a plain form submit (no JavaScript)', function () {
    config(['tools.whois.binary' => '/nonexistent/whois']);
    cfFake();
    $this->post('/recon', ['instruction' => CF_INSTRUCTION]);
    $pending = onlyPending();

    $this->post(route('pending.execute', $pending))
        ->assertRedirect(route('recon.show', ActivityLog::sole()->id))
        ->assertSessionHas('recon.status', 'execution_not_completed');

    $this->get('/recon/'.ActivityLog::sole()->id)->assertOk()->assertSee('command not found')->assertSee('is not installed on this machine')->assertSee('sudo apt install whois');
    expect($this->calls)->toBe(0);
});

// ------------------------------------------------------- install a missing tool (optional, off by default)

/** Fake sudo/apt-get with files that exist, and a runner that records argv and "installs" the tool by pointing its binary at one. */
function installSetup(object $t, bool $enabled = true, int $exit = 0, string $stderr = ''): array
{
    config([
        'tools.whois.binary' => '/nonexistent/whois',
        'tool_install.enabled' => $enabled,
        'tool_install.sudo' => '/usr/bin/env',
        'tool_install.apt_get' => '/usr/bin/env',
    ]);
    $log = (object) ['argv' => []];
    $runner = Mockery::mock(ProcessRunner::class);
    $runner->shouldReceive('run')->andReturnUsing(function (array $argv) use ($t, $log, $exit, $stderr) {
        $log->argv[] = $argv;
        if (($argv[1] ?? null) === '-n') { // the installer
            if ($exit === 0) {
                config(['tools.whois.binary' => '/usr/bin/env']); // "installed"
            }

            return new ProcessOutcome($exit, '', $stderr, 5, false, false);
        }
        $t->calls++; // the real tool

        return new ProcessOutcome(0, 'stub output', '', 3, false, false);
    });
    app()->instance(ProcessRunner::class, $runner);

    return [$log];
}

it('offers Install and run only when the operator enabled it, and then installs from the catalog package and runs', function () {
    [$log] = installSetup($this);
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk()
        ->assertJsonPath('allowed_actions', ['install', 'execute', 'edit', 'cancel'])->assertJsonPath('tool_not_installed.can_install', true);
    $pending = onlyPending();

    $this->postJson(route('pending.install', $pending), ['run' => 1, 'package' => 'evil; rm -rf /'])->assertOk()->assertJsonPath('status', 'executed');

    expect($log->argv[0])->toBe(['/usr/bin/env', '-n', '/usr/bin/env', 'install', '-y', '--no-install-recommends', 'whois'])
        ->and($this->calls)->toBe(1)
        ->and($pending->refresh()->status)->toBe('executed')
        ->and(ActivityLog::sole()->tool_install_status)->toBe('installed')
        ->and(ActivityLog::sole()->outcome)->toBe('executed');
});

it('installs without running when run is not requested, and the user still chooses', function () {
    installSetup($this);
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $pending = onlyPending();

    $this->postJson(route('pending.install', $pending))->assertOk()->assertJsonPath('status', 'tool_installed')
        ->assertJsonPath('allowed_actions', ['execute', 'edit', 'cancel']);

    expect($this->calls)->toBe(0)->and($pending->refresh()->status)->toBe('pending');
});

it('does nothing and says why when install is switched off', function () {
    [$log] = installSetup($this, enabled: false);
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $pending = onlyPending();

    $this->postJson(route('pending.install', $pending), ['run' => 1])->assertStatus(409)->assertJsonPath('status', 'tool_install_disabled');

    expect($log->argv)->toBe([])->and($this->calls)->toBe(0)->and($pending->refresh()->status)->toBe('pending');
});

it('reports a missing sudoers rule and leaves the action pending, without executing', function () {
    [$log] = installSetup($this, exit: 1, stderr: 'sudo: a password is required');
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $pending = onlyPending();

    $this->postJson(route('pending.install', $pending), ['run' => 1])->assertStatus(409)->assertJsonPath('status', 'tool_install_sudo_not_ready');

    expect($this->calls)->toBe(0)->and($pending->refresh()->status)->toBe('pending')->and(ActivityLog::sole()->tool_install_status)->toBe('sudo_not_ready');
});

it('lets only the owner install: another account gets 404 and nothing runs', function () {
    [$log] = installSetup($this);
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $pending = onlyPending();

    signIn();
    $this->postJson(route('pending.install', $pending), ['run' => 1])->assertNotFound();

    expect($log->argv)->toBe([])->and($this->calls)->toBe(0);
});

it('re-validates when the authorization ran out while installing, instead of executing', function () {
    [$log] = installSetup($this);
    cfFake();
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $pending = onlyPending();
    Carbon::setTestNow(Carbon::createFromTimestamp(signingVectors()['now'] + 120)); // past the 60 s window

    $r = $this->postJson(route('pending.install', $pending), ['run' => 1])->assertOk();

    expect($r->json('status'))->toBe('reauthorization_required')->and($this->calls)->toBe(0);
});

// ------------------------------------------- profile metadata (phase 3 groundwork)

it('stores the profile id and policy hash on the history row and the pending action, and Execute still works', function () {
    $hash = str_repeat('a', 64);
    cfFake('ALLOW', ['profile_id' => 'standard-2', 'policy_sha256' => $hash]);
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $pending = onlyPending();
    $log = ActivityLog::sole();

    expect($log->profile_id)->toBe('standard-2')->and($log->policy_sha256)->toBe($hash)
        ->and($pending->profile_id)->toBe('standard-2')->and($pending->policy_sha256)->toBe($hash)
        ->and($pending->toValidationResult()->profileId)->toBe('standard-2');

    $this->postJson(route('pending.execute', $pending))->assertOk()->assertJsonPath('status', 'executed'); // v1 signature unchanged
    expect($this->calls)->toBe(1);

    $html = $this->get('/recon/'.$log->id)->assertOk()->getContent();
    expect($html)->toContain('data-profile>standard-2')->toContain('sha256 aaaaaaaaaaaa…');
});

it('shows "not available" and still works when the backend reports no profile', function () {
    cfFake('ALLOW');
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();

    $html = $this->get('/recon/'.ActivityLog::sole()->id)->assertOk()->getContent();
    expect(ActivityLog::sole()->profile_id)->toBeNull()->and(onlyPending()->policy_sha256)->toBeNull()
        ->and($html)->toContain('data-profile>not available');
    $this->postJson(route('pending.execute', onlyPending()))->assertOk()->assertJsonPath('status', 'executed');
});

it('stores nothing for a malformed profile id or hash and the decision is unchanged', function () {
    cfFake('WARNING', ['profile_id' => '<script>alert(1)</script>', 'policy_sha256' => 'nope']);

    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk()->assertJsonPath('decision', 'WARNING');

    expect(ActivityLog::sole()->profile_id)->toBeNull()->and(ActivityLog::sole()->policy_sha256)->toBeNull();
});

// ------------------------------------------------------ authorization v2 in the flow

function cfV2Extra(array $authOver = []): array
{
    $v = collect(signingVectorsV2()['vectors'])->firstWhere('name', 'whois_domain_no_params');

    return [
        'profile_id' => $v['input']['profile_id'],
        'policy_sha256' => $v['input']['policy_sha256'],
        'authorization' => array_replace([
            'issued_at' => $v['issued_at'], 'expires_at' => $v['expires_at'], 'algorithm' => 'HMAC-SHA256',
            'signature' => $v['signature'], 'auth_version' => 2,
        ], $authOver),
    ];
}

it('executes a v2-signed ALLOW and keeps auth_version, profile and hash on the server', function () {
    cfFake('ALLOW', cfV2Extra());
    $r = $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $pending = onlyPending();

    expect($pending->authorization['auth_version'])->toBe(2)->and($pending->profile_id)->toBe(cfV2Extra()['profile_id'])
        ->and($r->getContent())->not->toContain(cfV2Extra()['authorization']['signature']);

    $this->postJson(route('pending.execute', $pending))->assertOk()->assertJsonPath('status', 'executed');
    expect($this->calls)->toBe(1);
});

it('refuses a v2 ALLOW whose stored profile or policy hash was changed after validation', function (string $column, string $value) {
    cfFake('ALLOW', cfV2Extra());
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();
    $pending = onlyPending();
    PendingAction::query()->whereKey($pending->id)->update([$column => $value]);

    $this->postJson(route('pending.execute', $pending))->assertStatus(409)->assertJsonPath('status', 'gate_refused');

    expect($this->calls)->toBe(0)->and($pending->refresh()->status)->toBe('refused')
        ->and(ActivityLog::sole()->gate_refusal)->toBe('signature_invalid');
})->with([
    'profile id' => ['profile_id', 'standard-1'],
    'policy hash' => ['policy_sha256', str_repeat('0', 64)],
]);

it('refuses an authorization format it does not verify, by name, without executing', function () {
    cfFake('ALLOW', cfV2Extra(['auth_version' => 3]));
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();

    $this->postJson(route('pending.execute', onlyPending()))->assertStatus(409)->assertJsonPath('status', 'gate_refused')
        ->assertJsonPath('message', fn ($m) => str_contains($m, 'auth_version'));

    expect($this->calls)->toBe(0)->and(ActivityLog::sole()->gate_refusal)->toBe('unsupported_auth_version');
});

it('fails closed at prepare time for a v2 ALLOW that lacks the profile binding', function () {
    cfFake('ALLOW', ['profile_id' => null] + cfV2Extra());

    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk()->assertJsonPath('decision', 'DENY')->assertJsonPath('fail_closed', true)
        ->assertJsonPath('allowed_actions', ['edit', 'cancel']);

    expect($this->calls)->toBe(0);
});

it('explains a DENY for a tool outside the scope from the reason code, without changing the decision', function (string $code, string $title) {
    cfFake('DENY', ['reason_details' => [['code' => $code, 'severity' => 'violation', 'field' => 'tool', 'message' => 'x']]]);

    $r = $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk();

    $r->assertJsonPath('decision', 'DENY')->assertJsonPath('allowed_actions', ['edit', 'cancel'])
        ->assertJsonPath('deny_notice.title', $title)->assertJsonPath('deny_notice.codes', [$code]);
    expect($r->json('deny_notice.text'))->toContain('nothing was run');
    $this->postJson(route('pending.execute', PendingAction::sole()))->assertForbidden();
    expect($this->calls)->toBe(0);
})->with([
    ['TOOL_NOT_ALLOWED', 'Tool outside the scope'],
    ['TOOL_EXPLICITLY_DENIED', 'Tool forbidden by the policy'],
    ['TARGET_OUT_OF_SCOPE', 'Target outside the scope'],
    ['RISK_HIGH', 'Denied by the Scope Enforcer'],
]);

it('gives no deny notice for ALLOW', function () {
    cfFake('ALLOW');
    $this->postJson('/recon', ['instruction' => CF_INSTRUCTION])->assertOk()->assertJsonPath('deny_notice', null);
});

it('shows the reason codes of the Scope Enforcer in English, falling back to its own text for an unknown code', function () {
    expect(App\Support\ReasonText::for(['code' => 'TOOL_NOT_ALLOWED', 'message' => 'Tool tidak ada dalam daftar yang diizinkan.']))->toBe('The tool is not on the allowed list.')
        ->and(App\Support\ReasonText::for(['code' => 'SOMETHING_NEW', 'message' => 'pesan baru']))->toBe('pesan baru')
        ->and(App\Support\ReasonText::for(['code' => 'SOMETHING_NEW']))->toBe('SOMETHING_NEW')
        ->and(App\Support\ReasonText::for([]))->toBe('');
});

it('shows every reason code of the Scope Enforcer in English', function (string $code) {
    expect(App\Support\ReasonText::for(['code' => $code, 'message' => 'pesan dari VM 2']))->not->toBe('pesan dari VM 2')->not->toBe($code);
})->with([
    'PARAM_OBJECT_UNKNOWN', 'PARAM_VERB_UNKNOWN', 'PARAM_VERB_FORBIDDEN', 'PARAM_OBJECT_ARG_INVALID', 'PARAM_VALUE_NEEDS_REVIEW',
    'PARAM_OPTION_NEEDS_REVIEW', 'PARAM_POSITIONAL_NEEDS_REVIEW', 'PARAM_SUBCOMMAND_NEEDS_REVIEW', 'PARAM_VERB_NEEDS_REVIEW',
    'PARAM_COMPANION_NEEDS_REVIEW', 'RISK_HIGH', 'RISK_MEDIUM', 'RISK_POLICY_BLOCKED', 'ENGAGEMENT_NOT_ACTIVE', 'TARGET_DNS_MISMATCH',
    'SESSION_RATE_LIMITED', 'SESSION_REQUEST_REPLAYED', 'SESSION_UNVERIFIABLE', 'SESSION_REPEATED_DENIALS', 'SESSION_TARGET_SPREAD',
]);
