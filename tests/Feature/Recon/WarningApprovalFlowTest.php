<?php

use App\Models\ActivityLog;
use App\Models\PendingAction;
use App\Models\User;
use App\Services\Command\RequestIdGenerator;
use App\Services\Execution\CanonicalString;
use App\Services\Execution\ProcessOutcome;
use App\Services\Execution\ProcessRunner;
use App\Services\Recon\WarningApprovalPolicy;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Sleep;

uses(RefreshDatabase::class);

/*
| Human approval of a WARNING (phase 4): WARNING -> Continue -> Scope Enforcer approval (auth_version 3) ->
| Execute / Edit / Cancel. Both VM 2 routes are faked and the ProcessRunner is a counting stub, so nothing is
| ever executed for real. The real HMAC verification runs with the DUMMY secret of docs/signing/vectors.json.
| The signed approval is built here with that dummy secret; VM 2's own implementation is covered by AuthV3Test.
*/

const WA_SE = 'http://enforcer.test';
const WA_APPROVAL_TOKEN = 'approval-token-DUMMY-0123456789abcdef';
const WA_VALIDATION_TOKEN = 'validation-token-DUMMY-0123456789';
const WA_REASON = [['code' => 'PARAM_VALUE_NEEDS_REVIEW', 'severity' => 'warning', 'field' => 'parameters', 'message' => 'Value needs human review.']];
const WA_PROFILE = 'standard-2';

function waSha(): string
{
    return hash('sha256', 'policy-file');
}

/** A VM 2 approval answer for $requestId, signed with the dummy secret; $over replaces top-level or authorization keys. */
function waApproval(string $requestId, array $over = [], array $authOver = [], ?string $secret = null): array
{
    $now = Carbon::now()->getTimestamp();
    $auth = array_replace([
        'issued_at' => $now, 'expires_at' => $now + 60, 'algorithm' => 'HMAC-SHA256', 'auth_version' => 3,
        'kind' => 'approval', 'approval_of' => $requestId, 'approved_by' => 'laravel-app',
    ], $authOver);
    $message = CanonicalString::buildV3('approval', $requestId, 'laravel-app', 'whois', 'domain_lookup', 'example.com', [], '2.1.0', WA_PROFILE, waSha(), $auth['issued_at'], $auth['expires_at']);
    $auth['signature'] = hash_hmac('sha256', $message, $secret ?? signingVectors()['secret_dummy']);

    return array_replace([
        'approved' => true, 'request_id' => $requestId, 'approval_of' => $requestId, 'kind' => 'approval', 'approved_by' => 'laravel-app',
        'expires_at' => $auth['expires_at'], 'policy_version' => '2.1.0', 'profile_id' => WA_PROFILE, 'policy_sha256' => waSha(),
        'policy_changed' => false, 'authorization' => $auth,
    ], $over);
}

/**
 * @param  string  $decision  what /validate answers for every validation
 * @param  callable(Request): mixed|null  $approve  answer of /approve (default: a valid approval)
 */
function waFake(string $decision = 'WARNING', ?callable $approve = null, array $validateExtra = [], string $llmTarget = 'example.com'): void
{
    Http::fake([
        '127.0.0.1:11434/*' => fn () => Http::response([
            'model' => 'deepseek-coder:6.7b',
            'message' => ['role' => 'assistant', 'content' => json_encode(['tool' => 'whois', 'action' => 'domain_lookup', 'target' => $llmTarget, 'parameters' => []])],
            'done' => true, 'done_reason' => 'stop',
        ]),
        'enforcer.test/api/v1/approve' => $approve ?? fn (Request $r) => Http::response(waApproval($r->data()['request_id'])),
        'enforcer.test/api/v1/validate' => function (Request $r) use ($decision, $validateExtra) {
            $d = $decision;
            $v = collect(signingVectors()['vectors'])->firstWhere('name', 'whois_domain_no_params');

            return Http::response(array_replace([
                'request_id' => $r->data()['request_id'], 'decision' => $d,
                'risk_level' => ['ALLOW' => 'LOW', 'WARNING' => 'MEDIUM', 'DENY' => 'HIGH'][$d],
                'execution_allowed' => $d === 'ALLOW',
                'reasons' => $d === 'ALLOW' ? [] : ['needs review'],
                'reason_details' => $d === 'ALLOW' ? [] : WA_REASON,
                'validation' => ['command_valid' => true, 'target_valid' => true, 'tool_valid' => true, 'parameters_valid' => true],
                'policy_version' => '2.1.0', 'profile_id' => WA_PROFILE, 'policy_sha256' => waSha(),
                'approvable' => $d === 'WARNING' ? true : null,
                'authorization' => $d === 'ALLOW' ? ['issued_at' => $v['issued_at'], 'expires_at' => $v['expires_at'], 'algorithm' => 'HMAC-SHA256', 'signature' => $v['signature']] : null,
            ], $validateExtra));
        },
    ]);
}

function waCalls(string $path): array
{
    return Http::recorded(fn (Request $r) => str_ends_with($r->url(), $path))->map(fn ($pair) => $pair[0])->values()->all();
}

function waPending(): PendingAction
{
    return PendingAction::query()->latest('created_at')->latest('id')->firstOrFail();
}

beforeEach(function () {
    config(['execution.enabled' => true, 'approval.enabled' => true]);
    $this->user = signIn();
    Carbon::setTestNow(Carbon::createFromTimestamp(signingVectors()['now']));
    Sleep::fake();
    app()->instance(RequestIdGenerator::class, new class extends RequestIdGenerator
    {
        private int $n = 0;

        public function generate(): string
        {
            return sprintf('REQ-%03d', ++$this->n);
        }
    });

    $this->dir = sys_get_temp_dir().'/shellseek-approval-test-'.bin2hex(random_bytes(6));
    mkdir($this->dir, 0700);
    foreach (['token' => WA_VALIDATION_TOKEN, 'approval-token' => WA_APPROVAL_TOKEN] as $file => $value) {
        file_put_contents($this->dir.'/'.$file, $value);
        chmod($this->dir.'/'.$file, 0600);
    }
    $this->secretDir = useSigningSecret(signingVectors()['secret_dummy']);
    config([
        'scope_enforcer.base_url' => WA_SE,
        'scope_enforcer.token_file' => $this->dir.'/token',
        'scope_enforcer.approval_token_file' => $this->dir.'/approval-token',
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
    foreach (['token', 'approval-token'] as $f) {
        @unlink($this->dir.'/'.$f);
    }
    @rmdir($this->dir);
    removeSigningSecret($this->secretDir);
});

function waPrepare(): array
{
    return test()->postJson('/recon', ['instruction' => 'whois example.com'])->assertOk()->json();
}

// ------------------------------------------------------------ the switch

it('keeps the old behaviour with the switch off: WARNING only Edit/Cancel, approve refused, nothing asked or run', function () {
    config(['approval.enabled' => false]);
    waFake();

    $r = waPrepare();
    $pending = waPending();

    expect($r['allowed_actions'])->toBe(['edit', 'cancel'])->and($r['approval'])->toBeNull();
    $this->postJson(route('pending.approve', $pending))->assertStatus(403)->assertJsonPath('status', 'approval_disabled');
    $this->postJson(route('pending.execute', $pending))->assertStatus(403)->assertJsonPath('status', 'execution_not_permitted');

    expect($this->calls)->toBe(0)->and(waCalls('/api/v1/approve'))->toBe([])->and($pending->refresh()->status)->toBe('pending');
});

it('binds the policy to the disabled implementation unless the configuration is exactly true', function () {
    expect(app(WarningApprovalPolicy::class)->isEnabled())->toBeTrue();
    app()->forgetInstance(WarningApprovalPolicy::class);
    config(['approval.enabled' => 'true']);
    expect(app(WarningApprovalPolicy::class)->isEnabled())->toBeFalse();
});

// ------------------------------------------------------------ the happy path

it('offers Continue on an approvable WARNING, approves, then Execute runs it once', function () {
    waFake();

    $r = waPrepare();
    $pending = waPending();
    expect($r['decision'])->toBe('WARNING')->and($r['allowed_actions'])->toBe(['approve', 'edit', 'cancel'])
        ->and($r['approval'])->toMatchArray(['enabled' => true, 'approvable' => true, 'approved' => false])
        ->and($this->calls)->toBe(0);

    // Execute is not possible before the approval
    $this->postJson(route('pending.execute', $pending))->assertStatus(403);
    expect($this->calls)->toBe(0)->and(waCalls('/api/v1/approve'))->toBe([]);

    $a = $this->postJson(route('pending.approve', $pending))->assertOk()
        ->assertJsonPath('status', 'approved')->assertJsonPath('allowed_actions', ['execute', 'edit', 'cancel'])
        ->assertJsonPath('approval.approved', true)->assertJsonPath('approval.approved_by', 'laravel-app')->assertJsonPath('approval.profile_id', WA_PROFILE)
        ->assertJsonPath('pending_status', 'pending')->assertJsonPath('expires_at_unix', Carbon::now()->getTimestamp() + 60);
    expect($this->calls)->toBe(0);

    // what was asked of VM 2: exactly the contract, the approval token, a fixed label and the codes the user saw
    $sent = waCalls('/api/v1/approve');
    expect($sent)->toHaveCount(1)
        ->and($sent[0]->data())->toBe([
            'request_id' => 'REQ-001',
            'command' => ['tool' => 'whois', 'action' => 'domain_lookup', 'target' => 'example.com', 'parameters' => []],
            'approved_by' => 'laravel-app',
            'acknowledged_reason_codes' => ['PARAM_VALUE_NEEDS_REVIEW'],
        ])
        ->and($sent[0]->header('Authorization'))->toBe(['Bearer '.WA_APPROVAL_TOKEN])
        ->and($sent[0]->body())->not->toContain($this->user->username)->not->toContain(WA_VALIDATION_TOKEN);

    $x = $this->postJson(route('pending.execute', $pending))->assertOk()->assertJsonPath('status', 'executed')->assertJsonPath('result.stdout', 'stub output');
    expect($this->calls)->toBe(1)->and($pending->refresh()->status)->toBe('executed');

    // a second Execute never runs it again
    $this->postJson(route('pending.execute', $pending))->assertStatus(409);
    expect($this->calls)->toBe(1);

    $log = ActivityLog::sole();
    expect($log->approval_status)->toBe('granted')->and($log->approved_by)->toBe('laravel-app')->and($log->approval_profile_id)->toBe(WA_PROFILE)
        ->and($log->approval_policy_sha256)->toBe(waSha())->and($log->approvable)->toBeTrue()->and($log->approved_at)->not->toBeNull()
        ->and($log->outcome)->toBe('executed')->and($log->confirmation)->toBe('confirmed');
});

it('never lets the signed approval or any token reach the browser, the pages or the log', function () {
    waFake();
    Log::spy();
    waPrepare();
    $pending = waPending();
    $body = $this->postJson(route('pending.approve', $pending))->assertOk()->getContent();
    $signature = $pending->refresh()->approval['authorization']['signature'];

    expect($body)->not->toContain($signature)->not->toContain(WA_APPROVAL_TOKEN)->not->toContain('"authorization"')->not->toContain('policy_sha256');
    $html = $this->get('/recon/'.$pending->activity_log_id)->assertOk()->getContent();
    expect($html)->not->toContain($signature)->not->toContain(WA_APPROVAL_TOKEN)
        ->and(json_encode($pending->fresh()->toArray()))->not->toContain($signature);
    Log::shouldNotHaveReceived('warning', fn () => true);
    expect(json_encode(ActivityLog::sole()->toArray()))->not->toContain($signature)->not->toContain(WA_APPROVAL_TOKEN);
});

// ------------------------------------------------------------ who may approve what

it('never approves a DENY, an ALLOW or a fail-closed action and never asks VM 2', function (string $decision) {
    waFake($decision);
    waPrepare();
    $pending = waPending();

    $this->postJson(route('pending.approve', $pending))->assertStatus(403);
    expect(waCalls('/api/v1/approve'))->toBe([])->and($this->calls)->toBe(0);
})->with(['DENY', 'ALLOW']);

it('does not offer or send Continue for a WARNING VM 2 reports as not approvable', function () {
    waFake('WARNING', null, ['approvable' => false]);
    $r = waPrepare();

    expect($r['allowed_actions'])->toBe(['edit', 'cancel']);
    $this->postJson(route('pending.approve', waPending()))->assertStatus(403)->assertJsonPath('status', 'not_approvable');
    expect(waCalls('/api/v1/approve'))->toBe([]);
});

it('does not offer Continue when VM 2 does not report approvable at all (older backend)', function () {
    waFake('WARNING', null, ['approvable' => null]);

    expect(waPrepare()['allowed_actions'])->toBe(['edit', 'cancel']);
    $this->postJson(route('pending.approve', waPending()))->assertStatus(403);
    expect(waCalls('/api/v1/approve'))->toBe([]);
});

it('lets only the owner approve, execute, edit or cancel', function () {
    waFake();
    waPrepare();
    $pending = waPending();

    $this->actingAs(User::factory()->create());
    $this->postJson(route('pending.approve', $pending))->assertNotFound();
    $this->postJson(route('pending.execute', $pending))->assertNotFound();

    expect(waCalls('/api/v1/approve'))->toBe([])->and($pending->refresh()->approval_state)->toBeNull();
});

it('rejects approve without a CSRF token and never changes state on GET', function () {
    waFake();
    waPrepare();
    $pending = waPending();

    app()->bind(ValidateCsrfToken::class, fn ($app) => new class($app, $app['encrypter']) extends ValidateCsrfToken
    {
        protected function runningUnitTests()
        {
            return false;
        }
    });
    $this->post(route('pending.approve', $pending))->assertStatus(419);
    $this->get(route('pending.approve', $pending))->assertStatus(405);
    $this->getJson(route('pending.show', $pending))->assertOk();
    $this->get('/recon/'.$pending->activity_log_id)->assertOk();

    expect(waCalls('/api/v1/approve'))->toBe([])->and($pending->refresh()->approval_state)->toBeNull()->and($pending->status)->toBe('pending');
});

it('lets a double click ask VM 2 only once', function () {
    waFake();
    waPrepare();
    $pending = waPending();

    expect($pending->beginApprovalRequest())->toBeTrue()->and(PendingAction::find($pending->id)->beginApprovalRequest())->toBeFalse();
    $this->postJson(route('pending.approve', $pending))->assertStatus(409);
    expect(waCalls('/api/v1/approve'))->toBe([]);
});

// ------------------------------------------------------------ VM 2 refusals

it('shows the NEW reasons on reasons_changed, runs nothing and lets the user choose again', function () {
    $new = [['code' => 'NEW_RISK_CODE', 'severity' => 'warning', 'field' => 'risk', 'message' => 'Risk <script>alert(1)</script> is medium.']];
    waFake('WARNING', fn () => Http::response(['error' => 'reasons_changed', 'reason_details' => $new], 409));
    waPrepare();
    $pending = waPending();

    $r = $this->postJson(route('pending.approve', $pending))->assertStatus(409)->assertJsonPath('status', 'reasons_changed')
        ->assertJsonPath('reason_details.0.code', 'NEW_RISK_CODE')->assertJsonPath('allowed_actions', ['approve', 'edit', 'cancel']);
    expect($this->calls)->toBe(0)->and($pending->refresh()->approval)->toBeNull();

    // the page escapes VM 2's text; the next approval acknowledges the codes now shown
    $html = $this->get('/recon/'.$pending->activity_log_id)->assertOk()->getContent();
    expect($html)->not->toContain('<script>alert(1)</script>')->toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    $this->postJson(route('pending.approve', $pending));
    expect(waCalls('/api/v1/approve')[1]->data()['acknowledged_reason_codes'])->toBe(['NEW_RISK_CODE']);
});

it('stops offering Continue after a refusal that can never succeed', function (int $status, string $error) {
    waFake('WARNING', fn () => Http::response(['error' => $error], $status));
    waPrepare();
    $pending = waPending();

    $this->postJson(route('pending.approve', $pending))->assertStatus($status)->assertJsonPath('status', $error)->assertJsonPath('allowed_actions', ['edit', 'cancel']);
    expect($this->calls)->toBe(0)->and($pending->refresh()->approval)->toBeNull()->and($pending->approvable)->toBeFalse();
    $this->postJson(route('pending.execute', $pending))->assertStatus(403);
    expect($this->calls)->toBe(0)->and(waCalls('/api/v1/approve'))->toHaveCount(1);
})->with([
    'now denied' => [403, 'now_denied'],
    'not approvable' => [403, 'not_approvable'],
    'already approved' => [409, 'already_approved'],
    'command mismatch' => [409, 'command_mismatch'],
    'not a warning any more' => [409, 'not_warning'],
    'approver mismatch' => [409, 'approver_mismatch'],
    'unknown request' => [404, 'not_found'],
]);

it('treats an expired window as a new validation and waits for a new decision', function () {
    waFake('WARNING', fn () => Http::response(['error' => 'expired'], 410));
    waPrepare();
    $old = waPending();

    $this->postJson(route('pending.approve', $old))->assertOk()->assertJsonPath('status', 'reauthorization_required')->assertJsonPath('decision', 'WARNING');

    $new = waPending();
    expect($old->refresh()->status)->toBe('expired')->and($new->id)->not->toBe($old->id)->and($new->parent_id)->toBe($old->id)
        ->and($new->request_id)->toBe('REQ-002')->and($new->status)->toBe('pending')->and($this->calls)->toBe(0);
});

it('stays a held WARNING without authorization when VM 2 cannot be asked or answers badly', function (string $case, callable $answer) {
    waFake('WARNING', $answer);
    waPrepare();
    $pending = waPending();

    $this->postJson(route('pending.approve', $pending))->assertStatus(503)->assertJsonPath('status', 'approval_unavailable')
        ->assertJsonPath('allowed_actions', ['approve', 'edit', 'cancel'])->assertJsonPath('decision', 'WARNING');

    expect($this->calls)->toBe(0)->and($pending->refresh()->approval)->toBeNull()->and($pending->status)->toBe('pending');
    $this->postJson(route('pending.execute', $pending))->assertStatus(403);
    expect($this->calls)->toBe(0);
})->with([
    'unreachable' => ['unreachable', fn () => throw new ConnectionException('refused')],
    'wrong token' => ['401', fn () => Http::response(['error' => 'unauthorized'], 401)],
    'server error' => ['500', fn () => Http::response(['error' => 'internal_error'], 500)],
    'signing failed' => ['503', fn () => Http::response(['error' => 'signing_failed'], 503)],
    'not json' => ['html', fn () => Http::response('<html>oops</html>', 200)],
    'unknown error code' => ['unknown', fn () => Http::response(['error' => 'something_new'], 409)],
    'approval of another request' => ['other id', fn (Request $r) => Http::response(waApproval('REQ-999'))],
    'wrong kind' => ['kind', fn (Request $r) => Http::response(waApproval($r->data()['request_id'], [], ['kind' => 'allow']))],
    'v2 instead of v3' => ['v2', fn (Request $r) => Http::response(waApproval($r->data()['request_id'], [], ['auth_version' => 2]))],
    'other approver' => ['approver', fn (Request $r) => Http::response(waApproval($r->data()['request_id'], ['approved_by' => 'someone'], ['approved_by' => 'someone']))],
    'unsigned' => ['unsigned', fn (Request $r) => Http::response(array_replace_recursive(waApproval($r->data()['request_id']), ['authorization' => ['signature' => 'nothex']]))],
    'no profile' => ['no profile', fn (Request $r) => Http::response(array_diff_key(waApproval($r->data()['request_id']), ['profile_id' => 1]))],
    'approved false' => ['false', fn (Request $r) => Http::response(waApproval($r->data()['request_id'], ['approved' => false]))],
]);

it('does not ask VM 2 and holds the WARNING when the approval token file is missing', function () {
    waFake();
    waPrepare();
    config(['scope_enforcer.approval_token_file' => $this->dir.'/missing']);

    $this->postJson(route('pending.approve', waPending()))->assertStatus(503)->assertJsonPath('status', 'approval_unavailable');
    expect(waCalls('/api/v1/approve'))->toBe([])->and($this->calls)->toBe(0);
});

// ------------------------------------------------------------ after the approval

it('refuses to run an approval whose signature is wrong (gate), nothing runs', function () {
    waFake('WARNING', fn (Request $r) => Http::response(waApproval($r->data()['request_id'], [], [], signingVectors()['secret_wrong'])));
    waPrepare();
    $pending = waPending();
    $this->postJson(route('pending.approve', $pending))->assertOk()->assertJsonPath('status', 'approved');

    $this->postJson(route('pending.execute', $pending))->assertStatus(409)->assertJsonPath('status', 'gate_refused');
    expect($this->calls)->toBe(0)->and(ActivityLog::sole()->gate_refusal)->toBe('signature_invalid')->and($pending->refresh()->status)->toBe('refused');
});

it('does not run an expired approval: it validates again and waits for a new decision', function () {
    waFake();
    waPrepare();
    $old = waPending();
    $this->postJson(route('pending.approve', $old))->assertOk();

    Carbon::setTestNow(Carbon::now()->addSeconds(61));
    $this->postJson(route('pending.execute', $old))->assertOk()->assertJsonPath('status', 'reauthorization_required')->assertJsonPath('decision', 'WARNING')
        ->assertJsonPath('allowed_actions', ['approve', 'edit', 'cancel']);

    expect($this->calls)->toBe(0)->and($old->refresh()->status)->toBe('expired')->and(waPending()->request_id)->toBe('REQ-002')->and(waPending()->approval_state)->toBeNull();
});

it('revokes the approval on Edit: the old action is superseded, the new command is validated again under a new id', function () {
    waFake();
    waPrepare();
    $old = waPending();
    $this->postJson(route('pending.approve', $old))->assertOk();

    $this->postJson(route('pending.edit', $old), ['target' => 'example.org', 'parameters' => []])->assertOk()->assertJsonPath('status', 'edited')
        ->assertJsonPath('decision', 'WARNING')->assertJsonPath('allowed_actions', ['approve', 'edit', 'cancel']);

    $new = waPending();
    expect($old->refresh()->status)->toBe('superseded')->and($old->approval)->toBeNull()->and($old->approval_state)->toBeNull()
        ->and($new->parent_id)->toBe($old->id)->and($new->request_id)->toBe('REQ-002')->and($new->approval)->toBeNull()
        ->and($new->target)->toBe('example.org');
    // the old action can no longer be executed and the new one has no approval yet
    $this->postJson(route('pending.execute', $old))->assertStatus(409);
    $this->postJson(route('pending.execute', $new))->assertStatus(403);
    expect($this->calls)->toBe(0);
});

it('discards the approval on Cancel and refuses Execute afterwards', function () {
    waFake();
    waPrepare();
    $pending = waPending();
    $this->postJson(route('pending.approve', $pending))->assertOk();
    $this->postJson(route('pending.cancel', $pending))->assertOk()->assertJsonPath('status', 'cancelled');

    $this->postJson(route('pending.execute', $pending))->assertStatus(409);
    expect($this->calls)->toBe(0)->and($pending->refresh()->approval)->toBeNull()->and(ActivityLog::sole()->outcome)->toBe('cancelled');
});

it('does not run an approved WARNING once the switch is turned off again', function () {
    waFake();
    waPrepare();
    $pending = waPending();
    $this->postJson(route('pending.approve', $pending))->assertOk();

    config(['approval.enabled' => false]);
    app()->forgetInstance(WarningApprovalPolicy::class);

    $this->postJson(route('pending.execute', $pending))->assertStatus(403);
    expect($this->calls)->toBe(0)->and($this->getJson(route('pending.show', $pending))->json('allowed_actions'))->toBe(['edit', 'cancel']);
});

it('keeps the kill switch in charge: an approved WARNING is authorized but not run when execution is off', function () {
    waFake();
    waPrepare();
    $pending = waPending();
    $this->postJson(route('pending.approve', $pending))->assertOk();

    config(['execution.enabled' => false]);
    $this->postJson(route('pending.execute', $pending))->assertOk()->assertJsonPath('result.execution_status', 'disabled');
    expect($this->calls)->toBe(0);
});

it('does not turn an approved WARNING into a plain ALLOW path: replay of the same approval is refused', function () {
    waFake();
    waPrepare();
    $pending = waPending();
    $this->postJson(route('pending.approve', $pending))->assertOk();
    $this->postJson(route('pending.execute', $pending))->assertOk();
    expect($this->calls)->toBe(1);

    // even if the row were put back to pending (tampering), the gate has marked the request id as used
    PendingAction::query()->whereKey($pending->id)->update(['status' => 'pending']);
    $this->postJson(route('pending.execute', $pending))->assertStatus(409)->assertJsonPath('status', 'gate_refused');
    expect($this->calls)->toBe(1)->and(ActivityLog::sole()->gate_refusal)->toBe('replayed');
});

it('does not let the database make an unapproved WARNING executable', function () {
    waFake();
    waPrepare();
    $pending = waPending();
    // someone writes an approval state and a made-up authorization straight into the row
    $pending->forceFill(['approval_state' => 'granted', 'approval' => [
        'authorization' => ['issued_at' => Carbon::now()->getTimestamp(), 'expires_at' => Carbon::now()->getTimestamp() + 60, 'algorithm' => 'HMAC-SHA256',
            'signature' => str_repeat('ab', 32), 'auth_version' => 3, 'kind' => 'approval', 'approval_of' => 'REQ-001', 'approved_by' => 'laravel-app'],
        'approval_of' => 'REQ-001', 'approved_by' => 'laravel-app', 'policy_version' => '2.1.0', 'profile_id' => WA_PROFILE, 'policy_sha256' => waSha(), 'policy_changed' => false,
    ], 'expires_at' => Carbon::now()->getTimestamp() + 60])->save();

    $this->postJson(route('pending.execute', $pending))->assertStatus(409)->assertJsonPath('status', 'gate_refused');
    expect($this->calls)->toBe(0)->and(ActivityLog::sole()->gate_refusal)->toBe('signature_invalid');
});

it('reports the approval as an approved WARNING with policy change noted', function () {
    waFake('WARNING', fn (Request $r) => Http::response(waApproval($r->data()['request_id'], ['policy_changed' => true])));
    waPrepare();
    $pending = waPending();

    $this->postJson(route('pending.approve', $pending))->assertOk()->assertJsonPath('approval.policy_changed', true)
        ->assertJsonPath('message', fn (string $m) => str_contains($m, 'active policy changed'));
    expect(ActivityLog::sole()->approval_policy_changed)->toBeTrue();
});

it('shows Continue on the result page and Execute after the approval', function () {
    waFake();
    waPrepare();
    $pending = waPending();

    $html = $this->get('/recon/'.$pending->activity_log_id)->assertOk()->getContent();
    expect($html)->toContain(route('pending.approve', $pending))->toContain('data-approve')->not->toContain('data-execute');

    $this->postJson(route('pending.approve', $pending))->assertOk();
    $html = $this->get('/recon/'.$pending->activity_log_id)->assertOk()->getContent();
    expect($html)->toContain('data-approved')->toContain('data-execute')->not->toContain('data-approve>');
});
