<?php

use App\Models\PolicyAdminAction;
use App\Models\User;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Promise\Create;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Sleep;

uses(RefreshDatabase::class);

/*
| The admin write pages of the policy profiles: validate, upload, activate, archive, delete, dry run, and the read
| pages (version, audit, guide). The admin API is faked; tokens are DUMMY values in temporary files. The Scope
| Enforcer decides everything; these tests prove what this application sends, to whom, and that it stays fail-closed.
*/

const PA_ADMIN = 'fake-admin-token-NeverShowMe-112233';
const PA_VALIDATION = 'fake-validation-token-NeverShowMe-445566';
const PA_A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const PA_B = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
const PA_FILE = '{"meta":{"profile_id":"custom-1","version":"1.0.0"},"note":"é / \\u00e9 raw bytes must stay as they are"}';

function paAdmin(): User
{
    $user = User::factory()->create();
    $user->forceFill(['is_admin' => true])->save();

    return signIn($user);
}

function paSent(string $method, string $path): ?Request
{
    return Http::recorded(fn (Request $r) => $r->method() === $method && parse_url($r->url(), PHP_URL_PATH) === $path)->map(fn ($p) => $p[0])->first();
}

beforeEach(function () {
    Sleep::fake();
    $this->dir = sys_get_temp_dir().'/shellseek-pa-test-'.bin2hex(random_bytes(6));
    mkdir($this->dir, 0700);
    foreach (['admin-token' => PA_ADMIN, 'token' => PA_VALIDATION] as $f => $v) {
        file_put_contents($this->dir.'/'.$f, $v);
        chmod($this->dir.'/'.$f, 0600);
    }
    config([
        'scope_enforcer.base_url' => 'http://enforcer.test',
        'scope_enforcer.admin_token_file' => $this->dir.'/admin-token',
        'scope_enforcer.token_file' => $this->dir.'/token',
        'llm.base_url' => 'http://127.0.0.1:11434',
    ]);

    $pointer = ['profile_id' => 'standard-2', 'version' => '2.1.0', 'sha256' => PA_A];
    $this->routes = [
        'GET /admin/v1/active' => fn () => Http::response(['pointer' => $pointer + ['activated_by' => 'cli-init', 'activated_at' => '2026-11-29T11:42:53.359Z', 'reason' => 'initial import'], 'runtime' => $pointer + ['state' => 'ok']]),
        'GET /admin/v1/policies' => fn () => Http::response(['versions' => [
            ['profile_id' => 'custom-1', 'version' => '1.0.0', 'state' => 'inactive', 'ever_active' => false, 'sha256' => PA_B, 'size' => 1000, 'created_at' => '2026-11-29T12:00:00.000Z', 'created_by' => 'laravel-admin'],
            ['profile_id' => 'standard-1', 'version' => '1.0.0', 'state' => 'archived', 'ever_active' => true, 'sha256' => PA_B, 'size' => 2000, 'created_at' => '2026-11-29T11:42:53.317Z', 'created_by' => 'cli-init'],
            ['profile_id' => 'standard-2', 'version' => '2.1.0', 'state' => 'active', 'ever_active' => true, 'sha256' => PA_A, 'size' => 3000, 'created_at' => '2026-11-29T11:42:53.274Z', 'created_by' => 'cli-init'],
        ]]),
        'GET /admin/v1/policies/custom-1/1.0.0' => fn () => Http::response(paDetail('custom-1', '1.0.0', 'inactive')),
        'GET /admin/v1/policies/standard-2/2.1.0' => fn () => Http::response(paDetail('standard-2', '2.1.0', 'active')),
        'GET /admin/v1/audit' => fn () => Http::response(['entries' => [
            ['seq' => 7, 'ts' => '2026-11-29T13:00:00.000Z', 'action' => 'activate', 'actor' => 'laravel-admin', 'result' => 'ok', 'sha256' => PA_A, 'profile_id' => 'custom-1', 'version' => '1.0.0', 'reason' => 'uji siklus'],
            ['seq' => 6, 'ts' => '2026-11-29T12:00:00.000Z', 'action' => 'upload', 'actor' => 'laravel-admin', 'result' => 'ok', 'sha256' => PA_B, 'profile_id' => 'custom-1', 'version' => '1.0.0'],
        ], 'next_before' => 6]),
        'GET /admin/v1/guidance' => fn () => Http::response(['guidance_version' => 'g1', 'principles' => [['id' => 'p', 'title' => 'Default deny', 'text' => 'Anything not listed is denied.']],
            'decisions' => [['decision' => 'ALLOW', 'meaning' => 'May run after you confirm.']], 'profiles' => [['profile_id' => 'standard-1', 'name' => 'Standard 1', 'summary' => 'Stricter.']],
            'ceiling' => ['text' => 'The ceiling is fixed.', 'cannot_change' => ['rm', 'sudo']], 'fields' => [['field' => 'engagement.allowed_targets', 'meaning' => 'Targets.', 'example' => '10.0.0.1']],
            'rule_examples' => [['title' => 'A port limit', 'snippet' => ['-p' => ['allow' => 50]]]], 'formats' => ['ip' => 'a.b.c.d']]),
        'POST /admin/v1/policies/validate' => fn () => Http::response(['ok' => true, 'sha256' => PA_B, 'size' => 90, 'error' => null, 'errors' => [], 'ceiling_violations' => [], 'coverage' => ['verified_percent' => 91.5, 'verified_decision_percent' => 0], 'diff_vs_active' => ['total_changes' => 1, 'truncated' => false, 'changes' => [['path' => 'tools.nmap.port_scan.-p', 'change' => 'changed', 'old' => ['max_ports' => 1000], 'new' => ['max_ports' => 50]]]]]),
        'POST /admin/v1/policies' => fn () => Http::response(['profile_id' => 'custom-1', 'version' => '1.0.0', 'state' => 'inactive', 'sha256' => PA_B, 'size' => 90, 'created_at' => 'x', 'created_by' => 'laravel-admin'], 201),
        'POST /admin/v1/policies/custom-1/1.0.0/activate' => fn () => Http::response(['profile_id' => 'custom-1', 'version' => '1.0.0', 'sha256' => PA_B, 'activated_by' => 'laravel-admin', 'activated_at' => 'x', 'reason' => 'r', 'action' => 'activate']),
        'POST /admin/v1/policies/custom-1/1.0.0/archive' => fn () => Http::response(['state' => 'archived']),
        'POST /admin/v1/policies/custom-1/1.0.0/trash' => fn () => Http::response(['state' => 'trashed']),
        'POST /admin/v1/evaluate' => fn () => Http::response(['dry_run' => true, 'decision' => 'WARNING', 'risk_level' => 'MEDIUM', 'reasons' => ['port count above the automatic limit'], 'policy_version' => '1.0.0', 'profile_id' => 'custom-1', 'policy_sha256' => PA_B]),
    ];
    Http::fake(['enforcer.test/*' => function (Request $r) {
        $h = $this->routes[$r->method().' '.parse_url($r->url(), PHP_URL_PATH)] ?? null;

        return $h ? $h($r) : Http::response(['error' => 'not_found'], 404);
    }]);
});

function paDetail(string $profile, string $version, string $state): array
{
    return ['profile_id' => $profile, 'version' => $version, 'state' => $state, 'ever_active' => $state === 'active', 'sha256' => PA_B, 'size' => 3000, 'created_at' => '2026-11-29T12:00:00.000Z', 'created_by' => 'laravel-admin',
        'ceiling_ok' => true,
        'document' => ['meta' => ['policy_version' => $version, 'description' => 'A tightened copy.'], 'engagement' => ['allowed_targets' => [['type' => 'ip', 'value' => '10.99.99.1']]],
            'tools' => ['nmap' => ['kind' => 'active', 'flags' => ['-p' => [], '-sV' => []]], 'whois' => ['kind' => 'passive', 'flags' => []]], 'explicit_deny_tools' => ['rm', 'sudo'],
            'runtime' => ['actions' => ['nmap' => ['service_detection' => []], 'whois' => ['domain_lookup' => []], 'tcpdump' => ['packet_capture' => []]]],
            'technique_catalog' => array_fill(0, 500, 'filler that must never be dumped on the page')],
        'coverage' => ['rules_total' => 100, 'rules_with_verified_source' => 90, 'verified_percent' => 90.0, 'verified_decision_percent' => 0, 'sources_by_type' => ['tool_doc' => 80, 'design_decision' => 10]]];
}

afterEach(function () {
    foreach (glob($this->dir.'/*') ?: [] as $f) {
        @unlink($f);
    }
    @rmdir($this->dir);
});

// ------------------------------------------------------------ who sees what

it('shows write controls to an admin only', function () {
    signIn();
    $normal = $this->get('/scope-enforcer/profiles')->assertOk()->getContent();
    expect($normal)->not->toContain('id="upload-link"')->not->toContain('Activate…')->not->toContain('>Archive<')->not->toContain('>Delete<')
        ->and($normal)->toContain('Audit trail')->toContain('>View<');

    paAdmin();
    $admin = $this->get('/scope-enforcer/profiles')->assertOk()->getContent();
    expect($admin)->toContain('id="upload-link"')->toContain('Activate…')->not->toContain('>Archive<')->not->toContain('>Delete<');
    // dry run, archive and delete live on the version page
    expect($this->get('/scope-enforcer/profiles/custom-1/1.0.0')->getContent())->toContain('Dry run…')->toContain('>Archive<')->toContain('>Delete<');
    // the active version cannot be archived, deleted or activated again; a trashed or ever-active one is not deletable
    expect(preg_match('#<td class="mono">standard-2</td>.*?</tr>#s', $admin, $row))->toBe(1)
        ->and($row[0])->not->toContain('Activate…')->not->toContain('>Archive<')->not->toContain('>Delete<')
        ->and(preg_match('#<td class="mono">standard-1</td>.*?</tr>#s', $admin, $row1))->toBe(1)
        ->and($row1[0])->not->toContain('>Delete<');
});

it('has no profile choice in the chat and none in a validation request', function () {
    signIn();

    $html = $this->get('/recon')->assertOk()->getContent();

    expect($html)->not->toContain('name="profile')->not->toContain('profile_id');
});

// ------------------------------------------------------------ validate / upload

it('forwards the file unchanged with the admin token and the fixed actor label, and records which admin acted', function () {
    $admin = paAdmin();

    $this->post('/scope-enforcer/profiles/validate', ['policy' => UploadedFile::fake()->createWithContent('custom.json', PA_FILE)])
        ->assertRedirect(route('scope-enforcer.profiles.upload'));

    $sent = paSent('POST', '/admin/v1/policies/validate');
    expect($sent->body())->toBe(PA_FILE)
        ->and($sent->header('Authorization'))->toBe(['Bearer '.PA_ADMIN])
        ->and($sent->header('X-Admin-Actor'))->toBe(['laravel-admin'])
        ->and($sent->header('Content-Type')[0])->toContain('application/json');
    Http::assertNotSent(fn (Request $r) => in_array('Bearer '.PA_VALIDATION, $r->header('Authorization'), true));
    // no account name or id leaves this machine
    Http::assertNotSent(fn (Request $r) => str_contains(json_encode($r->headers()), $admin->username) || str_contains($r->body(), $admin->username));

    $row = PolicyAdminAction::sole();
    expect($row->user_id)->toBe($admin->id)->and($row->action)->toBe('validate')->and($row->result)->toBe('ok')->and($row->sha256)->toBe(PA_B);
});

it('shows the check report and stores nothing for "check only"', function () {
    paAdmin();
    $this->post('/scope-enforcer/profiles/validate', ['policy' => UploadedFile::fake()->createWithContent('custom.json', PA_FILE)]);

    $html = $this->get('/scope-enforcer/profiles/upload')->assertOk()->getContent();

    expect($html)->toContain('id="policy-report"')->toContain('The file passed the check. Nothing was stored.')->toContain('bbbbbbbbbbbbbbbb…')
        ->toContain('Difference from the active version')->toContain('id="policy-diff"')->toContain('tools.nmap.port_scan.-p')->toContain('{&quot;max_ports&quot;:1000}')->toContain('1 change(s)')->toContain('91.5%');
    expect(paSent('POST', '/admin/v1/policies'))->toBeNull();
});

it('uploads as an inactive version, goes to the version page and never activates', function () {
    paAdmin();

    $r = $this->post('/scope-enforcer/profiles', ['policy' => UploadedFile::fake()->createWithContent('custom.json', PA_FILE)]);

    $r->assertRedirect(route('scope-enforcer.profiles.show', ['custom-1', '1.0.0']))->assertSessionHas('recon.status', 'uploaded');
    expect(paSent('POST', '/admin/v1/policies')->body())->toBe(PA_FILE)
        ->and(paSent('POST', '/admin/v1/policies/custom-1/1.0.0/activate'))->toBeNull()
        ->and(PolicyAdminAction::sole())->action->toBe('upload')->profile_id->toBe('custom-1')->version->toBe('1.0.0')->result->toBe('ok');
    $this->get('/scope-enforcer/profiles/custom-1/1.0.0')->assertOk()->assertSee('inactive version');
});

it('shows why an upload was rejected, per violation, and stores nothing', function (int $status, array $body, string $needle, string $result) {
    paAdmin();
    $this->routes['POST /admin/v1/policies'] = fn () => Http::response($body, $status);

    $this->post('/scope-enforcer/profiles', ['policy' => UploadedFile::fake()->createWithContent('custom.json', PA_FILE)])->assertRedirect(route('scope-enforcer.profiles.upload'));
    $html = $this->get('/scope-enforcer/profiles/upload')->assertOk()->getContent();

    expect($html)->toContain('Upload rejected. Nothing was stored.')->toContain($needle)
        ->and(PolicyAdminAction::sole()->result)->toBe($result);
})->with([
    'ceiling' => [422, ['error' => 'rejected', 'detail' => 'Unggahan ditolak.', 'reason' => 'ceiling', 'errors' => [], 'ceiling_violations' => [['code' => 'TARGET_OUTSIDE', 'path' => 'engagement.allowed_targets', 'message' => 'target di luar ruang target ceiling']]], 'TARGET_OUTSIDE', 'rejected'],
    'ceiling explained' => [422, ['error' => 'rejected', 'detail' => 'x', 'reason' => 'ceiling', 'errors' => [], 'ceiling_violations' => []], 'does not match the rules of this installation', 'rejected'],
    'schema explained' => [422, ['error' => 'rejected', 'detail' => 'x', 'reason' => 'schema', 'errors' => [], 'ceiling_violations' => []], 'does not match the policy schema', 'rejected'],
    'not json (e.g. YAML)' => [422, ['error' => 'rejected', 'detail' => 'x', 'reason' => 'invalid_json', 'errors' => [], 'ceiling_violations' => []], 'accepts JSON only (not YAML)', 'rejected'],
    'schema' => [422, ['error' => 'rejected', 'detail' => 'Unggahan ditolak.', 'reason' => 'schema', 'errors' => ['tools.nmap: unknown key'], 'ceiling_violations' => []], 'tools.nmap: unknown key', 'rejected'],
    'version exists' => [409, ['error' => 'version_exists', 'detail' => 'Versi sudah ada.'], 'version_exists', 'conflict'],
    'too large' => [413, ['error' => 'too_large', 'detail' => 'Terlalu besar.'], 'Terlalu besar.', 'too_large'],
]);

it('refuses a missing or oversized file before anything is sent', function () {
    paAdmin();

    $this->from('/scope-enforcer/profiles/upload')->post('/scope-enforcer/profiles', [])->assertSessionHasErrors('policy');
    $this->from('/scope-enforcer/profiles/upload')->post('/scope-enforcer/profiles', ['policy' => UploadedFile::fake()->create('big.json', 2049)])->assertSessionHasErrors('policy');

    Http::assertNothingSent();
    expect(PolicyAdminAction::count())->toBe(0);
});

// ----------------------------------------------------------------- activation

it('takes the version the admin saw as active from the server session, never from the form', function () {
    paAdmin();
    $this->get('/scope-enforcer/profiles/custom-1/1.0.0/activate')->assertOk()->assertSee('id="current-active"', false)->assertSee('standard-2 2.1.0');

    $this->post('/scope-enforcer/profiles/custom-1/1.0.0/activate', [
        'reason' => 'uji siklus',
        'expected_active' => ['profile_id' => 'evil', 'version' => '9.9.9'], // must be ignored
    ])->assertRedirect(route('scope-enforcer.profiles'))->assertSessionHas('recon.status', 'activated');

    $body = json_decode(paSent('POST', '/admin/v1/policies/custom-1/1.0.0/activate')->body(), true);
    expect($body)->toBe(['reason' => 'Activated from the ShellSeek web interface', 'expected_active' => ['profile_id' => 'standard-2', 'version' => '2.1.0']])
        ->and(PolicyAdminAction::sole())->action->toBe('activate')->reason->toBe('Activated from the ShellSeek web interface')->result->toBe('ok');
});

it('does not activate without the confirmation page or twice from one confirmation', function () {
    paAdmin();

    // no confirmation page opened first
    $this->post('/scope-enforcer/profiles/custom-1/1.0.0/activate', ['reason' => 'x'])->assertRedirect(route('scope-enforcer.profiles.activate.form', ['custom-1', '1.0.0']))->assertSessionHas('recon.status', 'confirm_first');
    $this->get('/scope-enforcer/profiles/custom-1/1.0.0/activate');
    expect(paSent('POST', '/admin/v1/policies/custom-1/1.0.0/activate'))->toBeNull();

    // one confirmation, one activation: a second click needs a new confirmation
    $this->post('/scope-enforcer/profiles/custom-1/1.0.0/activate', ['reason' => 'ok'])->assertSessionHas('recon.status', 'activated');
    $this->post('/scope-enforcer/profiles/custom-1/1.0.0/activate', ['reason' => 'ok'])->assertSessionHas('recon.status', 'confirm_first');
    expect(Http::recorded(fn (Request $r) => str_ends_with($r->url(), '/activate'))->count())->toBe(1);
});

it('says so when the active version changed meanwhile, and when it is a rollback', function () {
    paAdmin();
    $this->get('/scope-enforcer/profiles/custom-1/1.0.0/activate');
    $this->routes['POST /admin/v1/policies/custom-1/1.0.0/activate'] = fn () => Http::response(['error' => 'active_changed', 'detail' => 'x', 'active' => ['profile_id' => 'standard-1', 'version' => '1.0.0']], 409);

    $this->post('/scope-enforcer/profiles/custom-1/1.0.0/activate', ['reason' => 'x'])->assertSessionHas('recon.message', fn ($m) => str_contains($m, 'changed while you were deciding') && str_contains($m, 'Nothing was activated'));
    expect(PolicyAdminAction::sole()->result)->toBe('conflict')->and(PolicyAdminAction::sole()->code)->toBe('active_changed');

    $this->get('/scope-enforcer/profiles/custom-1/1.0.0/activate');
    $this->routes['POST /admin/v1/policies/custom-1/1.0.0/activate'] = fn () => Http::response(['profile_id' => 'custom-1', 'version' => '1.0.0', 'sha256' => PA_B, 'action' => 'rollback']);
    $this->post('/scope-enforcer/profiles/custom-1/1.0.0/activate', ['reason' => 'back'])->assertSessionHas('recon.message', fn ($m) => str_starts_with($m, 'Rolled back to'));
});

it('does not offer activation when the versions cannot be read', function () {
    paAdmin();
    $this->routes['GET /admin/v1/active'] = fn () => Http::response('boom', 500);

    $html = $this->get('/scope-enforcer/profiles/custom-1/1.0.0/activate')->assertOk()->getContent();

    expect($html)->toContain('id="activate-unavailable"')->not->toContain('id="activate-form"');
    // and without that page open, a POST cannot activate
    $this->post('/scope-enforcer/profiles/custom-1/1.0.0/activate', ['reason' => 'x'])->assertSessionHas('recon.status', 'confirm_first');
    expect(paSent('POST', '/admin/v1/policies/custom-1/1.0.0/activate'))->toBeNull();
});

// ------------------------------------------------------------ archive / delete

it('archives and deletes through the right admin routes and reports refusals', function () {
    paAdmin();

    $this->post('/scope-enforcer/profiles/custom-1/1.0.0/archive')->assertSessionHas('recon.status', 'archived');
    $this->delete('/scope-enforcer/profiles/custom-1/1.0.0')->assertSessionHas('recon.status', 'trashed');
    expect(paSent('POST', '/admin/v1/policies/custom-1/1.0.0/archive'))->not->toBeNull()->and(paSent('POST', '/admin/v1/policies/custom-1/1.0.0/trash'))->not->toBeNull();

    $this->routes['POST /admin/v1/policies/custom-1/1.0.0/archive'] = fn () => Http::response(['error' => 'is_active', 'detail' => 'Versi aktif tidak dapat diarsipkan.'], 409);
    $this->routes['POST /admin/v1/policies/custom-1/1.0.0/trash'] = fn () => Http::response(['error' => 'was_active', 'detail' => 'Pernah aktif.'], 409);
    $this->post('/scope-enforcer/profiles/custom-1/1.0.0/archive')->assertSessionHas('recon.message', fn ($m) => str_contains($m, 'is_active') && str_contains($m, 'Nothing was changed'));
    $this->delete('/scope-enforcer/profiles/custom-1/1.0.0')->assertSessionHas('recon.message', fn ($m) => str_contains($m, 'was_active'));
    expect(PolicyAdminAction::pluck('result')->all())->toBe(['ok', 'ok', 'conflict', 'conflict']);
});

// -------------------------------------------------------------------- dry run

it('sends a structured command to the dry-run route and shows only a decision', function () {
    paAdmin();

    $this->post('/scope-enforcer/profiles/custom-1/1.0.0/evaluate', ['tool' => 'nmap', 'action' => 'service_detection', 'target' => '10.99.99.1', 'parameters_text' => "-sV\n  -p \n\n1-80\n"])
        ->assertRedirect(route('scope-enforcer.profiles.evaluate.form', ['custom-1', '1.0.0']));

    $body = json_decode(paSent('POST', '/admin/v1/evaluate')->body(), true);
    expect($body)->toBe(['profile_id' => 'custom-1', 'version' => '1.0.0', 'command' => ['tool' => 'nmap', 'action' => 'service_detection', 'target' => '10.99.99.1', 'parameters' => ['-sV', '-p', '1-80']]]);

    $html = $this->get('/scope-enforcer/profiles/custom-1/1.0.0/evaluate')->assertOk()->getContent();
    $main = substr($html, (int) strpos($html, '<main'));
    expect($html)->toContain('id="eval-result"')->toContain('WARNING')->toContain('port count above the automatic limit')->toContain('executes nothing')
        ->and(substr_count($main, '<form'))->toBe(1)->and($main)->not->toContain('Execute');
    expect(PolicyAdminAction::sole()->action)->toBe('evaluate');
});

it('refuses a dry run with too many or too long parameters before sending', function () {
    paAdmin();

    $this->from('/x')->post('/scope-enforcer/profiles/custom-1/1.0.0/evaluate', ['tool' => 'nmap', 'action' => 'a', 'target' => 't', 'parameters_text' => implode("\n", range(1, 21))])->assertSessionHasErrors('parameters_text');
    $this->from('/x')->post('/scope-enforcer/profiles/custom-1/1.0.0/evaluate', ['tool' => 'nmap', 'action' => 'a', 'target' => 't', 'parameters_text' => str_repeat('a', 129)])->assertSessionHasErrors('parameters_text');
    $this->from('/x')->post('/scope-enforcer/profiles/custom-1/1.0.0/evaluate', ['tool' => '', 'action' => 'a', 'target' => 't'])->assertSessionHasErrors('tool');

    Http::assertNothingSent();
});

// ----------------------------------------------------- failure and fail-closed

it('stays a labelled state, never a 500, when a write cannot reach or satisfy the Scope Enforcer', function (string $case, string $needle, string $result) {
    paAdmin();
    match ($case) {
        'unreachable' => $this->routes['POST /admin/v1/policies'] = fn (Request $r) => Create::rejectionFor(new ConnectException('refused', $r->toPsrRequest(), null, ['errno' => 7])),
        'unauthorized' => $this->routes['POST /admin/v1/policies'] = fn () => Http::response(['error' => 'unauthorized'], 401),
        'forbidden' => $this->routes['POST /admin/v1/policies'] = fn () => Http::response(['error' => 'forbidden'], 403),
        'server error' => $this->routes['POST /admin/v1/policies'] = fn () => Http::response('boom', 500),
        'garbage' => $this->routes['POST /admin/v1/policies'] = fn () => Http::response('<<not json>>', 201),
        'no token' => config(['scope_enforcer.admin_token_file' => $this->dir.'/missing']),
    };

    $this->post('/scope-enforcer/profiles', ['policy' => UploadedFile::fake()->createWithContent('custom.json', PA_FILE)])->assertRedirect(route('scope-enforcer.profiles.upload'));
    $html = $this->get('/scope-enforcer/profiles/upload')->assertOk()->getContent();

    expect($html)->toContain('Upload rejected. Nothing was stored.')->toContain($needle)->not->toContain(PA_ADMIN)->not->toContain($this->dir)
        ->and(PolicyAdminAction::sole()->result)->toBe($result);
})->with([
    ['unreachable', 'could not be reached', 'unreachable'],
    ['unauthorized', 'refused the admin token', 'unauthorized'],
    ['forbidden', 'refused this source address', 'forbidden'],
    ['server error', 'internal error', 'error'],
    ['garbage', 'unexpected format', 'invalid'],
    ['no token', 'token file is missing', 'not_configured'],
]);

it('sends nothing when the local admin audit cannot be written', function () {
    paAdmin();
    Schema::drop('policy_admin_actions');

    $this->post('/scope-enforcer/profiles/validate', ['policy' => UploadedFile::fake()->createWithContent('custom.json', PA_FILE)])->assertStatus(503);
    $this->post('/scope-enforcer/profiles/custom-1/1.0.0/archive')->assertStatus(503);

    Http::assertNothingSent();
});

// ----------------------------------------------------------------- read pages

it('shows one version as a summary, not as a dump of the whole file', function () {
    signIn();

    $html = $this->get('/scope-enforcer/profiles/custom-1/1.0.0')->assertOk()->getContent();

    expect($html)->toContain('A tightened copy.')->toContain('10.99.99.1')->toContain('within the ceiling')->toContain('id="version-tools"')->toContain('nmap')
        ->toContain('rm, sudo')->toContain('tool_doc: 80')->toContain('0% of the rules have a verified source for the DECISION')
        ->and($html)->not->toContain('filler that must never be dumped')
        ->and(strlen($html))->toBeLessThan(40000);
});

it('shows the audit trail to everyone and the local admin actions to admins only', function () {
    $admin = paAdmin();
    PolicyAdminAction::create(['action' => 'activate', 'profile_id' => 'custom-1', 'version' => '1.0.0', 'result' => 'ok', 'reason' => 'uji siklus'])->forceFill(['user_id' => $admin->id])->save();

    $html = $this->get('/scope-enforcer/profiles/audit')->assertOk()->getContent();
    expect($html)->toContain('id="audit-trail"')->toContain('laravel-admin')->toContain('Older entries')->toContain('id="local-actions"')->toContain($admin->username);

    signIn(User::factory()->create());
    $normal = $this->get('/scope-enforcer/profiles/audit')->assertOk()->getContent();
    expect($normal)->toContain('id="audit-trail"')->not->toContain('id="local-actions"')->not->toContain($admin->username);
});

it('shows the guidance as given and survives an odd shape or a failure', function () {
    signIn();
    $html = $this->get('/scope-enforcer/profiles/guide')->assertOk()->getContent();
    expect($html)->toContain('Default deny')->toContain('Anything not listed is denied.')->toContain('The ceiling is fixed.')->toContain('engagement.allowed_targets');

    $this->routes['GET /admin/v1/guidance'] = fn () => Http::response(['principles' => 'not a list', 'ceiling' => 'x', 'formats' => 5]);
    $this->get('/scope-enforcer/profiles/guide')->assertOk();

    $this->routes['GET /admin/v1/guidance'] = fn () => Http::response('boom', 500);
    $this->get('/scope-enforcer/profiles/guide')->assertOk()->assertSee('id="guide-unavailable"', false);
});

it('stays a 200 on every read page when the admin API is down', function (string $url) {
    signIn();
    $this->routes = [];

    $this->get($url)->assertOk();
})->with(['/scope-enforcer/profiles', '/scope-enforcer/profiles/audit', '/scope-enforcer/profiles/guide', '/scope-enforcer/profiles/custom-1/1.0.0']);

// ---------------------------------------------------------------------- escape

it('escapes every text that comes from the Scope Enforcer or the admin', function () {
    paAdmin();
    $evil = '<script>alert(1)</script>';
    $this->routes['POST /admin/v1/policies'] = fn () => Http::response(['error' => 'rejected', 'detail' => $evil, 'reason' => 'schema', 'errors' => [$evil], 'ceiling_violations' => [['code' => 'X', 'path' => $evil, 'message' => $evil]]], 422);
    $this->routes['POST /admin/v1/evaluate'] = fn () => Http::response(['decision' => 'DENY', 'risk_level' => 'HIGH', 'reasons' => [$evil], 'policy_version' => $evil, 'profile_id' => 'custom-1']);
    $this->routes['GET /admin/v1/audit'] = fn () => Http::response(['entries' => [['seq' => 1, 'ts' => $evil, 'action' => $evil, 'actor' => $evil, 'result' => 'ok', 'reason' => $evil]], 'next_before' => null]);

    $this->post('/scope-enforcer/profiles', ['policy' => UploadedFile::fake()->createWithContent('custom.json', PA_FILE)]);
    $upload = $this->get('/scope-enforcer/profiles/upload')->assertOk()->getContent();
    $this->post('/scope-enforcer/profiles/custom-1/1.0.0/evaluate', ['tool' => 'nmap', 'action' => 'a', 'target' => $evil]);
    $eval = $this->get('/scope-enforcer/profiles/custom-1/1.0.0/evaluate')->assertOk()->getContent();
    $audit = $this->get('/scope-enforcer/profiles/audit')->assertOk()->getContent();

    foreach ([$upload, $eval, $audit] as $html) {
        expect($html)->toContain('&lt;script&gt;alert(1)&lt;/script&gt;')->not->toContain('<script>alert(1)</script>');
    }
});

it('never shows a token or a token file path on any admin page', function (string $url) {
    paAdmin();

    $html = $this->get($url)->assertOk()->getContent();

    expect($html)->not->toContain(PA_ADMIN)->not->toContain(PA_VALIDATION)->not->toContain($this->dir)->not->toContain('Bearer');
})->with(['/scope-enforcer/profiles', '/scope-enforcer/profiles/upload', '/scope-enforcer/profiles/custom-1/1.0.0/activate', '/scope-enforcer/profiles/custom-1/1.0.0/evaluate', '/scope-enforcer/profiles/audit', '/scope-enforcer/profiles/guide']);

it('says that a version does not exist instead of saying the Scope Enforcer is unreachable', function () {
    paAdmin();

    $show = $this->get('/scope-enforcer/profiles/ghost/9.9.9')->assertOk()->getContent();
    $activate = $this->get('/scope-enforcer/profiles/ghost/9.9.9/activate')->assertOk()->getContent();

    foreach ([$show, $activate] as $html) {
        expect($html)->toContain('has no such version')->not->toContain('could not be reached');
    }
    expect($activate)->toContain('id="activate-unavailable"')->not->toContain('id="activate-form"');
});


// ------------------------------------------------------------ form editor (derive)

function paFullDoc(string $profile, string $version, int $maxPorts = 1000): array
{
    return array_replace(paDetail($profile, $version, 'inactive'), ['document' => [
        'meta' => ['policy_version' => $version, 'profile_id' => $profile, 'description' => 'Base', 'created_at' => '2026-11-29T12:00:00Z', 'created_by' => 'build', 'schema_version' => 1],
        'engagement' => ['allowed_targets' => [['type' => 'ip', 'value' => '10.99.99.1']], 'scope_name' => 'lab'],
        'tools' => [
            'nmap' => ['kind' => 'active', 'flags' => ['-p' => ['arity' => 1, 'port_list' => ['max_ports' => $maxPorts, 'warning_max_ports' => 5000]], '-sV' => ['arity' => 0]]],
            'whois' => ['kind' => 'passive', 'flags' => (object) []],
        ],
        'runtime' => ['actions' => ['nmap' => ['service_detection' => (object) []], 'whois' => ['domain_lookup' => (object) []]], 'actions_pending' => (object) []],
        'explicit_deny_tools' => ['rm' => ['reason' => 'r']],
    ]]);
}

function paRuleKey(): string
{
    return substr(sha1("nmap\x1f-p\x1fport_list"), 0, 12);
}

beforeEach(function () {
    $this->routes['GET /admin/v1/policies/standard-2/2.1.0'] = fn () => Http::response(paFullDoc('standard-2', '2.1.0'));
});

it('lists the numeric limits and the tools of a version in the form editor', function () {
    paAdmin();

    $html = $this->get('/scope-enforcer/profiles/standard-2/2.1.0/derive')->assertOk()->getContent();

    expect($html)->toContain('id="derive-form"')->toContain('id="derive-limits"')->toContain('max_ports')->toContain('(now 1000, not higher)')
        ->toContain('name="n['.paRuleKey().'][max_ports]"')->toContain('id="derive-tools"')->toContain('value="whois"')
        ->toContain('value="custom"')->toContain('value="2.1.1"')->toContain('can only lower a limit or switch a tool off');
});

it('builds a tighter new file, checks it with the Scope Enforcer and stores nothing for "check only"', function () {
    $admin = paAdmin();

    $this->post('/scope-enforcer/profiles/standard-2/2.1.0/derive', [
        'new_profile_id' => 'custom', 'new_version' => '1.0.0', 'description' => 'Stricter port limits', 'mode' => 'check',
        'n' => [paRuleKey() => ['max_ports' => '50', 'warning_max_ports' => '100']], 'disable' => ['whois'],
    ])->assertRedirect(route('scope-enforcer.profiles.upload'));

    $sent = json_decode(paSent('POST', '/admin/v1/policies/validate')->body());
    expect($sent->meta)->toMatchObject(['profile_id' => 'custom', 'policy_version' => '1.0.0', 'description' => 'Stricter port limits', 'parent_version' => 'standard-2:2.1.0', 'created_by' => 'shellseek-form'])
        ->and($sent->tools->nmap->flags->{'-p'}->port_list)->toEqual((object) ['max_ports' => 50, 'warning_max_ports' => 100])
        ->and(array_keys((array) $sent->runtime->actions))->toBe(['nmap'])
        ->and(paSent('POST', '/admin/v1/policies'))->toBeNull();
    $raw = paSent('POST', '/admin/v1/policies/validate')->body();
    expect($raw)->toContain('"flags":{}')->toContain('"actions_pending":{}')->not->toContain($admin->username);

    $row = PolicyAdminAction::sole();
    expect($row->action)->toBe('validate')->and($row->reason)->toBe('derived from standard-2 2.1.0')->and($row->user_id)->toBe($admin->id);
    $this->get('/scope-enforcer/profiles/upload')->assertOk()->assertSee('The file passed the check. Nothing was stored.');
});

it('stores the derived file as an inactive version and goes to its page', function () {
    paAdmin();

    $this->post('/scope-enforcer/profiles/standard-2/2.1.0/derive', [
        'new_profile_id' => 'custom-1', 'new_version' => '1.0.0', 'description' => 'Stricter', 'mode' => 'upload',
        'n' => [paRuleKey() => ['max_ports' => '1000', 'warning_max_ports' => '5000']],
    ])->assertRedirect(route('scope-enforcer.profiles.show', ['custom-1', '1.0.0']))->assertSessionHas('recon.status', 'uploaded');

    expect(paSent('POST', '/admin/v1/policies'))->not->toBeNull()->and(paSent('POST', '/admin/v1/policies/custom-1/1.0.0/activate'))->toBeNull()
        ->and(PolicyAdminAction::sole())->action->toBe('upload')->reason->toBe('derived from standard-2 2.1.0');
});

it('refuses a loosened limit, an unknown rule, a standard- id and a tool that is not active', function (array $override, string $needle) {
    paAdmin();

    $this->post('/scope-enforcer/profiles/standard-2/2.1.0/derive', $override + [
        'new_profile_id' => 'custom', 'new_version' => '1.0.0', 'description' => 'x', 'mode' => 'upload', 'n' => [paRuleKey() => ['max_ports' => '10']],
    ]);

    expect(implode(' ', session('derive_errors', [])))->toContain($needle)
        ->and(paSent('POST', '/admin/v1/policies'))->toBeNull()->and(paSent('POST', '/admin/v1/policies/validate'))->toBeNull()->and(PolicyAdminAction::count())->toBe(0);
})->with([
    'raised limit' => fn () => [['n' => [paRuleKey() => ['max_ports' => '2000']]], 'can only tighten'],
    'unknown rule' => fn () => [['n' => ['deadbeef0000' => ['max_ports' => '1']]], 'Unknown rule'],
    'standard id' => fn () => [['new_profile_id' => 'standard-9'], 'must not start with "standard-"'],
    'tool not active' => fn () => [['disable' => ['curl']], 'not active in the base version'],
    'not a number' => fn () => [['n' => [paRuleKey() => ['max_ports' => 'lots']]], 'whole number'],
]);

it('keeps the derive form behind the admin check and shows an unreadable base as unavailable', function () {
    signIn();
    $this->get('/scope-enforcer/profiles/standard-2/2.1.0/derive')->assertForbidden();
    $this->post('/scope-enforcer/profiles/standard-2/2.1.0/derive', ['mode' => 'upload'])->assertForbidden();
    $this->get('/scope-enforcer/profiles/compare')->assertForbidden();
    $this->post('/scope-enforcer/profiles/compare', [])->assertForbidden();
    Http::assertNothingSent();

    paAdmin();
    $this->routes['GET /admin/v1/policies/standard-2/2.1.0'] = fn () => Http::response('boom', 500);
    $this->get('/scope-enforcer/profiles/standard-2/2.1.0/derive')->assertOk()->assertSee('id="derive-unavailable"', false);
    $this->post('/scope-enforcer/profiles/standard-2/2.1.0/derive', ['new_profile_id' => 'custom', 'new_version' => '1.0.0', 'description' => 'x', 'mode' => 'upload'])
        ->assertRedirect(route('scope-enforcer.profiles.derive.form', ['standard-2', '2.1.0']));
    expect(paSent('POST', '/admin/v1/policies'))->toBeNull();
});

// ----------------------------------------------------------- compare + batch dry run

it('compares two versions rule by rule', function () {
    paAdmin();
    $this->routes['GET /admin/v1/policies/custom-1/1.0.0'] = fn () => Http::response(paFullDoc('custom-1', '1.0.0', 50));

    $html = $this->get('/scope-enforcer/profiles/compare?a=standard-2:2.1.0&b=custom-1:1.0.0')->assertOk()->getContent();

    expect($html)->toContain('id="compare-diff"')->toContain('tools.nmap.flags.-p.port_list.max_ports')->toContain('1 change(s)')
        ->toContain('<option value="standard-2:2.1.0" selected>')->toContain('<option value="custom-1:1.0.0" selected>')
        ->and($html)->toContain('id="compare-form"')->not->toContain('id="compare-results"');

    $same = $this->get('/scope-enforcer/profiles/compare?a=standard-2:2.1.0&b=standard-2:2.1.0')->assertOk()->getContent();
    expect($same)->toContain('id="compare-same"');
});

it('shows the compare page without a diff until two valid versions are chosen, and survives odd input', function () {
    paAdmin();

    expect($this->get('/scope-enforcer/profiles/compare')->assertOk()->getContent())->not->toContain('id="compare-diff"')->not->toContain('id="compare-form"');
    $this->get('/scope-enforcer/profiles/compare?a=nope&b=../../etc')->assertOk();
    $this->get('/scope-enforcer/profiles/compare?a=standard-2:2.1.0&b=ghost:9.9.9')->assertOk()->assertSee('id="compare-error"', false);
    $this->routes = [];
    $this->get('/scope-enforcer/profiles/compare')->assertOk()->assertSee('id="compare-unavailable"', false);
});

it('dry-runs several commands on two versions and shows where the decisions differ, executing nothing', function () {
    $admin = paAdmin();
    $this->routes['GET /admin/v1/policies/custom-1/1.0.0'] = fn () => Http::response(paFullDoc('custom-1', '1.0.0', 50));
    $this->routes['POST /admin/v1/evaluate'] = function (Request $r) {
        $b = json_decode($r->body(), true);
        $wide = in_array('1-80', $b['command']['parameters'], true) && $b['profile_id'] === 'custom-1';

        return Http::response(['dry_run' => true, 'decision' => $wide ? 'WARNING' : 'ALLOW', 'risk_level' => $wide ? 'MEDIUM' : 'LOW', 'reasons' => $wide ? ['port count above the automatic limit'] : [], 'profile_id' => $b['profile_id']]);
    };

    $this->post('/scope-enforcer/profiles/compare', ['a' => 'standard-2:2.1.0', 'b' => 'custom-1:1.0.0', 'commands' => "nmap service_detection 10.99.99.1 -sV -p 1-80\n\nwhois domain_lookup example.com\n"])
        ->assertRedirect(route('scope-enforcer.profiles.compare', ['a' => 'standard-2:2.1.0', 'b' => 'custom-1:1.0.0']));

    $sent = Http::recorded(fn (Request $r) => str_ends_with($r->url(), '/admin/v1/evaluate'))->map(fn ($p) => json_decode($p[0]->body(), true));
    expect($sent)->toHaveCount(4)
        ->and($sent[0])->toBe(['profile_id' => 'standard-2', 'version' => '2.1.0', 'command' => ['tool' => 'nmap', 'action' => 'service_detection', 'target' => '10.99.99.1', 'parameters' => ['-sV', '-p', '1-80']]])
        ->and($sent[1]['profile_id'])->toBe('custom-1');
    Http::assertNotSent(fn (Request $r) => str_contains($r->url(), '/api/v1/validate'));

    $html = $this->get('/scope-enforcer/profiles/compare?a=standard-2:2.1.0&b=custom-1:1.0.0')->assertOk()->getContent();
    expect($html)->toContain('id="compare-results"')->toContain('1 of 2 differ')->toContain('data-differs="yes"')->toContain('data-differs="no"')->toContain('port count above the automatic limit')
        ->and($html)->not->toContain('Execute');
    // no account name leaves this machine (it only shows in the sidebar of this page)
    Http::assertNotSent(fn (Request $r) => str_contains(json_encode($r->headers()), $admin->username) || str_contains($r->body(), $admin->username));
    expect(PolicyAdminAction::sole())->action->toBe('evaluate')->reason->toBe('compare 2 command(s) with custom-1 1.0.0')->result->toBe('ok');
});

it('refuses a malformed command line, too many commands or no versions before anything is sent', function (array $override, string $field) {
    paAdmin();

    $this->from('/x')->post('/scope-enforcer/profiles/compare', $override + ['a' => 'standard-2:2.1.0', 'b' => 'custom-1:1.0.0', 'commands' => 'nmap service_detection 10.99.99.1'])->assertSessionHasErrors($field);

    Http::assertNothingSent();
    expect(PolicyAdminAction::count())->toBe(0);
})->with([
    'too few words' => fn () => [['commands' => 'nmap service_detection'], 'commands'],
    'no commands' => fn () => [['commands' => " \n "], 'commands'],
    'too many commands' => fn () => [['commands' => implode("\n", array_fill(0, 21, 'nmap a 1.1.1.1'))], 'commands'],
    'too many parameters' => fn () => [['commands' => 'nmap a 1.1.1.1 '.implode(' ', range(1, 21))], 'commands'],
    'bad version reference' => fn () => [['a' => '../etc:x'], 'a'],
]);

it('labels a failed dry run instead of failing the page', function () {
    paAdmin();
    $this->routes['POST /admin/v1/evaluate'] = fn () => Http::response(['error' => 'not_found', 'detail' => 'x'], 404);

    $this->post('/scope-enforcer/profiles/compare', ['a' => 'standard-2:2.1.0', 'b' => 'standard-2:2.1.0', 'commands' => 'nmap service_detection 10.99.99.1']);
    $html = $this->get('/scope-enforcer/profiles/compare?a=standard-2:2.1.0&b=standard-2:2.1.0')->assertOk()->getContent();

    expect($html)->toContain('not evaluated (not_found)')->and(PolicyAdminAction::sole()->result)->toBe('error');
});

it('shows the editor and compare entry points only to an admin', function () {
    signIn();
    expect($this->get('/scope-enforcer/profiles')->getContent())->not->toContain('id="compare-link"')
        ->and($this->get('/scope-enforcer/profiles/custom-1/1.0.0')->getContent())->not->toContain('id="derive-link"');

    paAdmin();
    expect($this->get('/scope-enforcer/profiles')->getContent())->toContain('id="compare-link"')
        ->and($this->get('/scope-enforcer/profiles/custom-1/1.0.0')->getContent())->toContain('id="derive-link"');
});


// ------------------------------------------------------------ tools of a profile versus this machine

function paTools(string $whoisBinary = '/nonexistent/whois'): void
{
    config(['tools.nmap.binary' => '/usr/bin/env', 'tools.whois.binary' => $whoisBinary, 'tools.tcpdump' => null]);
}

it('counts the tools of a version as installed, not installed and not known to this application', function () {
    paTools();
    signIn();

    $html = $this->get('/scope-enforcer/profiles/custom-1/1.0.0')->assertOk()->getContent();

    expect($html)->toContain('id="tool-summary"')
        ->and($html)->toMatch('#id="tools-installed">1</strong>#')->toMatch('#id="tools-missing">1</strong>#')->toMatch('#id="tools-unknown">1</strong>#')
        ->and($html)->toContain('sudo apt install whois')->toContain('tcpdump')
        ->and($html)->not->toContain('id="install-tools"')->not->toContain('/usr/bin/env');
});

it('shows the active profile tool summary on the Profiles page', function () {
    paTools();
    signIn();

    $this->get('/scope-enforcer/profiles')->assertOk()->assertSee('Tools on this machine')->assertSee('not installed');
});

it('tells an admin that installing is off and offers no install button by default', function () {
    paTools();
    paAdmin();

    $html = $this->get('/scope-enforcer/profiles/custom-1/1.0.0')->assertOk()->getContent();

    expect($html)->toContain('TOOL_INSTALL_ENABLED')->not->toContain('id="install-tools"');
});

it('lets an admin install the missing tools and reports one notification: new, already installed, failed', function () {
    paTools();
    config(['tool_install.enabled' => true, 'tool_install.sudo' => '/usr/bin/env', 'tool_install.apt_get' => '/usr/bin/env']);
    $argv = [];
    $runner = Mockery::mock(App\Services\Execution\ProcessRunner::class);
    $runner->shouldReceive('run')->andReturnUsing(function (array $a) use (&$argv) {
        $argv[] = $a;
        config(['tools.whois.binary' => '/usr/bin/env']); // "installed"

        return new App\Services\Execution\ProcessOutcome(0, '', '', 5, false, false);
    });
    app()->instance(App\Services\Execution\ProcessRunner::class, $runner);
    $admin = paAdmin();

    expect($this->get('/scope-enforcer/profiles/custom-1/1.0.0')->getContent())->toContain('id="install-tools"');

    $this->post('/scope-enforcer/profiles/custom-1/1.0.0/install-tools')
        ->assertRedirect('/scope-enforcer/profiles/custom-1/1.0.0')
        ->assertSessionHas('recon.message', '1 newly installed, 1 already installed, 0 failed, 1 not known to this application.');

    expect($argv)->toHaveCount(1)->and($argv[0])->toBe(['/usr/bin/env', '-n', '/usr/bin/env', 'install', '-y', '--no-install-recommends', 'whois']);
    $row = PolicyAdminAction::where('action', 'install_tools')->sole();
    expect($row->user_id)->toBe($admin->id)->and($row->result)->toBe('ok');
    // nothing was sent to the Scope Enforcer that changes anything
    expect(paSent('POST', '/admin/v1/policies'))->toBeNull();
});

it('reports a failed install per tool without hiding it, and still counts the others', function () {
    paTools();
    config(['tool_install.enabled' => false]); // installing switched off: the missing tool fails with the reason
    $runner = Mockery::mock(App\Services\Execution\ProcessRunner::class);
    $runner->shouldNotReceive('run');
    app()->instance(App\Services\Execution\ProcessRunner::class, $runner);
    paAdmin();

    $this->post('/scope-enforcer/profiles/custom-1/1.0.0/install-tools')
        ->assertSessionHas('recon.tone', 'warn')
        ->assertSessionHas('recon.message', fn ($m) => str_contains($m, '0 newly installed, 1 already installed, 1 failed') && str_contains($m, 'TOOL_INSTALL_ENABLED'));
});

it('does not let a normal account install tools', function () {
    paTools();
    config(['tool_install.enabled' => true]);
    $runner = Mockery::mock(App\Services\Execution\ProcessRunner::class);
    $runner->shouldNotReceive('run');
    app()->instance(App\Services\Execution\ProcessRunner::class, $runner);
    signIn();

    $this->post('/scope-enforcer/profiles/custom-1/1.0.0/install-tools')->assertForbidden();

    expect(PolicyAdminAction::count())->toBe(0);
});

it('offers a drag-and-drop zone that accepts JSON only', function () {
    paAdmin();
    $this->get('/scope-enforcer/profiles/upload')->assertOk()->assertSee('id="policy-drop"', false)->assertSee('does not read YAML');
});

it('shows the step-by-step guide even when the Scope Enforcer guidance cannot be read', function () {
    paAdmin();
    $this->get('/scope-enforcer/profiles/guide')->assertOk()->assertSee('id="guide-steps"', false)->assertSee('YAML is not accepted');
});

it('shows the tool summary on the activation page and reports it after activating, installing nothing', function () {
    paTools();
    paAdmin();

    $this->get('/scope-enforcer/profiles/custom-1/1.0.0/activate')->assertOk()->assertSee('id="tool-summary"', false)->assertSee('id="tools-missing">1</strong>', false);

    $r = $this->post('/scope-enforcer/profiles/custom-1/1.0.0/activate', ['reason' => 'uji'])->assertSessionHas('recon.status', 'activated');
    $msg = session('recon.message');
    expect($msg)->toContain('Tools on this machine: 1 of 3 installed, 1 not installed (whois)')->toContain('1 not known to this application')->toContain('Nothing was installed.');
});

it('asks for no reason and always sends the same neutral one to the Scope Enforcer', function () {
    paAdmin();
    $this->get('/scope-enforcer/profiles/custom-1/1.0.0/activate')->assertOk()->assertDontSee('name="reason"', false);

    $this->post('/scope-enforcer/profiles/custom-1/1.0.0/activate', ['reason' => 'ignored text'])->assertSessionHas('recon.status', 'activated');

    $body = json_decode(paSent('POST', '/admin/v1/policies/custom-1/1.0.0/activate')->body(), true);
    expect($body['reason'])->toBe('Activated from the ShellSeek web interface');
});
