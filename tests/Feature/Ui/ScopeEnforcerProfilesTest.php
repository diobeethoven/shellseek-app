<?php

use App\Models\ActivityLog;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Promise\Create;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Sleep;

uses(RefreshDatabase::class);

/*
| The read-only Profiles page and the admin client behind it. The admin API is faked; the admin
| token is a DUMMY value in a temporary file. Nothing here writes to the Scope Enforcer.
*/

const SP_ADMIN = 'fake-admin-token-NeverShowMe-135790';
const SP_VALIDATION = 'fake-validation-token-NeverShowMe-24680';
const SP_A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const SP_B = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

function spActive(array $pointer = [], array $runtime = []): array
{
    return [
        'pointer' => array_replace(['profile_id' => 'standard-2', 'version' => '2.1.0', 'sha256' => SP_A, 'activated_by' => 'cli-init', 'activated_at' => '2026-11-29T11:42:53.359Z', 'reason' => 'initial import'], $pointer),
        'runtime' => array_replace(['state' => 'ok', 'profile_id' => 'standard-2', 'version' => '2.1.0', 'sha256' => SP_A], $runtime),
    ];
}

function spVersions(array $extra = []): array
{
    return ['versions' => [
        ['profile_id' => 'standard-1', 'version' => '1.0.0', 'state' => 'inactive', 'ever_active' => false, 'sha256' => SP_B, 'size' => 822875, 'created_at' => '2026-11-29T11:42:53.317Z', 'created_by' => 'cli-init'],
        ['profile_id' => 'standard-2', 'version' => '2.1.0', 'state' => 'active', 'ever_active' => true, 'sha256' => SP_A, 'size' => 821644, 'created_at' => '2026-11-29T11:42:53.274Z', 'created_by' => 'cli-init'],
        ...$extra,
    ]];
}

function spRow(array $o = []): ActivityLog
{
    return ownedBy(ActivityLog::create(array_replace([
        'instruction' => 'x', 'stage' => 'validate', 'outcome' => 'allowed', 'request_id' => 'REQ-'.bin2hex(random_bytes(6)),
        'tool' => 'nmap', 'decision' => 'ALLOW', 'policy_version' => '2.1.0', 'profile_id' => 'standard-2', 'policy_sha256' => SP_A, 'origin' => 'backend',
    ], $o)));
}

beforeEach(function () {
    signIn(); // a normal account: the page is readable by everyone who is signed in
    Sleep::fake();
    $this->dir = sys_get_temp_dir().'/shellseek-profiles-test-'.bin2hex(random_bytes(6));
    mkdir($this->dir, 0700);
    file_put_contents($this->dir.'/admin-token', SP_ADMIN);
    chmod($this->dir.'/admin-token', 0600);
    file_put_contents($this->dir.'/token', SP_VALIDATION);
    chmod($this->dir.'/token', 0600);
    config([
        'scope_enforcer.base_url' => 'http://enforcer.test',
        'scope_enforcer.admin_token_file' => $this->dir.'/admin-token',
        'scope_enforcer.token_file' => $this->dir.'/token',
        'llm.base_url' => 'http://127.0.0.1:11434',
    ]);

    $this->active = fn () => Http::response(spActive());
    $this->policies = fn () => Http::response(spVersions());
    Http::fake([
        'enforcer.test/admin/v1/active' => fn () => ($this->active)(),
        'enforcer.test/admin/v1/policies' => fn () => ($this->policies)(),
        'enforcer.test/health' => fn () => Http::response(['status' => 'ok']),
        '127.0.0.1:11434/api/tags' => fn () => Http::response(['models' => [['name' => 'deepseek-coder:6.7b']]]),
    ]);
});

afterEach(function () {
    @unlink($this->dir.'/admin-token');
    @unlink($this->dir.'/token');
    @rmdir($this->dir);
});

// ------------------------------------------------------------------ content

it('shows the official active profile and every version', function () {
    $html = $this->get('/scope-enforcer/profiles')->assertOk()->getContent();

    expect($html)->toContain('id="active-profile" class="mono">standard-2')->toContain('id="active-version" class="mono">2.1.0')
        ->and($html)->toContain('aaaaaaaaaaaaaaaa…')->toContain('cli-init')->toContain('initial import')
        ->and($html)->toContain('id="profile-versions"')->toContain('standard-1')->toContain('1.0.0')->toContain('INACTIVE')->toContain('ACTIVE')
        ->and($html)->toContain('same as the pointer')
        ->and($html)->not->toContain('id="profiles-unavailable"')->not->toContain('id="runtime-differs"')->not->toContain('id="differs-from-last-seen"');
});

it('lists versions of a profile newest first', function () {
    $this->policies = fn () => Http::response(spVersions([
        ['profile_id' => 'standard-2', 'version' => '2.10.0', 'state' => 'archived', 'ever_active' => true, 'sha256' => SP_B, 'size' => 1024, 'created_at' => null, 'created_by' => null],
    ]));

    $html = $this->get('/scope-enforcer/profiles')->assertOk()->getContent();

    expect(strpos($html, '2.10.0'))->toBeLessThan(strpos($html, '<td class="mono">2.1.0'));
});

it('shows the official profile on the Status page too', function () {
    $html = $this->get('/scope-enforcer')->assertOk()->getContent();

    expect($html)->toContain('id="official-profile"')->toContain('standard-2')->toContain('official, from the Scope Enforcer');
});

// ---------------------------------------------------- what is sent to VM 2

it('reads with the admin token only, with GET only, and never sends the validation token', function () {
    $this->get('/scope-enforcer/profiles')->assertOk();

    Http::assertSentCount(2);
    Http::assertSent(fn (Request $r) => $r->method() === 'GET' && $r->url() === 'http://enforcer.test/admin/v1/active' && $r->header('Authorization') === ['Bearer '.SP_ADMIN]);
    Http::assertSent(fn (Request $r) => $r->method() === 'GET' && $r->url() === 'http://enforcer.test/admin/v1/policies' && $r->header('Authorization') === ['Bearer '.SP_ADMIN]);
    Http::assertNotSent(fn (Request $r) => in_array('Bearer '.SP_VALIDATION, $r->header('Authorization'), true));
    Http::assertNotSent(fn (Request $r) => $r->method() !== 'GET');
});

it('lets a normal account read but never write: every write route answers 403 and nothing is sent', function (string $method, string $url) {
    expect($this->call($method, $url)->getStatusCode())->toBe(403);
    Http::assertNothingSent();
})->with([
    ['POST', '/scope-enforcer/profiles'],
    ['POST', '/scope-enforcer/profiles/validate'],
    ['POST', '/scope-enforcer/profiles/standard-2/2.1.0/activate'],
    ['POST', '/scope-enforcer/profiles/standard-2/2.1.0/archive'],
    ['POST', '/scope-enforcer/profiles/standard-2/2.1.0/evaluate'],
    ['DELETE', '/scope-enforcer/profiles/standard-2/2.1.0'],
    ['GET', '/scope-enforcer/profiles/upload'],
    ['GET', '/scope-enforcer/profiles/standard-2/2.1.0/activate'],
    ['GET', '/scope-enforcer/profiles/standard-2/2.1.0/evaluate'],
]);

it('has no route that can replace or patch the page', function (string $method) {
    expect($this->call($method, '/scope-enforcer/profiles')->getStatusCode())->toBeIn([404, 405]);
    Http::assertNothingSent();
})->with(['PUT', 'PATCH', 'DELETE']);

// ---------------------------------------------------------- failure states

it('stays a 200 with a labelled state when the admin API cannot be read', function (string $case, string $needle) {
    match ($case) {
        'no token file' => config(['scope_enforcer.admin_token_file' => $this->dir.'/missing']),
        'insecure token file' => chmod($this->dir.'/admin-token', 0644),
        'unauthorized' => $this->active = fn () => Http::response(['detail' => 'nope'], 401),
        'forbidden' => $this->active = fn () => Http::response(['detail' => 'nope'], 403),
        'unreachable' => $this->active = fn (Request $r) => Create::rejectionFor(new ConnectException('refused', $r->toPsrRequest(), null, ['errno' => 7])),
        'server error' => $this->active = fn () => Http::response('boom', 500),
        'garbage' => $this->active = fn () => Http::response('<<not json>>', 200),
        'list instead of object' => $this->active = fn () => Http::response([1, 2], 200),
        'wrong shape' => $this->active = fn () => Http::response(['pointer' => ['profile_id' => 'standard-2'], 'runtime' => []], 200),
    };

    $html = $this->get('/scope-enforcer/profiles')->assertOk()->getContent();

    expect($html)->toContain('id="profiles-unavailable"')->toContain($needle)->not->toContain('id="active-profile"')
        ->and($html)->not->toContain(SP_ADMIN)->not->toContain($this->dir);
    $this->get('/scope-enforcer')->assertOk()->assertSee('not available');
})->with([
    ['no token file', 'admin token file is missing'],
    ['insecure token file', 'admin token file is missing'],
    ['unauthorized', 'refused the admin token'],
    ['forbidden', 'refused the admin token'],
    ['unreachable', 'could not be reached'],
    ['server error', 'answered with an error (HTTP 500)'],
    ['garbage', 'unexpected format'],
    ['list instead of object', 'unexpected format'],
    ['wrong shape', 'unexpected format'],
]);

it('shows the active profile even when the versions list cannot be read, and the reverse', function () {
    $this->policies = fn () => Http::response('boom', 500);
    $html = $this->get('/scope-enforcer/profiles')->assertOk()->getContent();
    expect($html)->toContain('id="active-profile"')->not->toContain('id="profile-versions"')->toContain('answered with an error (HTTP 500)');

    $this->policies = fn () => Http::response(spVersions());
    $this->active = fn () => Http::response('boom', 500);
    $html = $this->get('/scope-enforcer/profiles')->assertOk()->getContent();
    expect($html)->toContain('id="profiles-unavailable"')->toContain('id="profile-versions"');
});

it('rejects a version row with a malformed identity instead of showing it', function (array $bad) {
    $this->policies = fn () => Http::response(spVersions([$bad]));

    $html = $this->get('/scope-enforcer/profiles')->assertOk()->getContent();

    expect($html)->not->toContain('id="profile-versions"')->toContain('unexpected format');
})->with([
    'markup in the profile' => [['profile_id' => '<script>alert(1)</script>', 'version' => '1.0.0', 'state' => 'inactive', 'sha256' => SP_A]],
    'bad hash' => [['profile_id' => 'custom-1', 'version' => '1.0.0', 'state' => 'inactive', 'sha256' => 'not-a-hash']],
    'bad version' => [['profile_id' => 'custom-1', 'version' => '../../etc', 'state' => 'inactive', 'sha256' => SP_A]],
    'bad state' => [['profile_id' => 'custom-1', 'version' => '1.0.0', 'state' => '<b>x</b>', 'sha256' => SP_A]],
]);

// --------------------------------------------------------------- comparisons

it('warns when the last validation was decided under another profile or policy file', function (array $row, bool $warns) {
    spRow($row);

    $html = $this->get('/scope-enforcer/profiles')->assertOk()->getContent();

    expect(str_contains($html, 'id="differs-from-last-seen"'))->toBe($warns);
})->with([
    'same profile and hash' => [[], false],
    'other profile' => [['profile_id' => 'standard-1', 'policy_version' => '1.0.0'], true],
    'same profile, other hash' => [['policy_sha256' => SP_B], true],
    'older row without a hash' => [['policy_sha256' => null], false],
]);

it('says nothing about a difference when no validation reported a profile', function () {
    spRow(['profile_id' => null, 'policy_sha256' => null, 'policy_version' => '2.0.2']);

    expect($this->get('/scope-enforcer/profiles')->assertOk()->getContent())->not->toContain('id="differs-from-last-seen"');
});

it('compares only with the signed-in account\'s own last validation', function () {
    $other = App\Models\User::factory()->create();
    ownedBy(ActivityLog::create(['instruction' => 'x', 'stage' => 'validate', 'outcome' => 'allowed', 'profile_id' => 'standard-1', 'policy_sha256' => SP_B, 'policy_version' => '1.0.0']), $other);

    expect($this->get('/scope-enforcer/profiles')->assertOk()->getContent())->not->toContain('id="differs-from-last-seen"');
});

it('warns when the running service did not load what the pointer says', function () {
    $this->active = fn () => Http::response(spActive([], ['version' => '2.0.2', 'sha256' => SP_B, 'state' => 'degraded']));

    $html = $this->get('/scope-enforcer/profiles')->assertOk()->getContent();

    expect($html)->toContain('id="runtime-differs"')->toContain('did not load the active pointer')->toContain('degraded')->not->toContain('same as the pointer');
});

// ------------------------------------------------------------------- escape

it('escapes free text from the admin API', function () {
    $this->active = fn () => Http::response(spActive(['activated_by' => '<script>alert(1)</script>', 'reason' => '<img src=x onerror=alert(2)>']));

    $html = $this->get('/scope-enforcer/profiles')->assertOk()->getContent();

    expect($html)->toContain('&lt;script&gt;alert(1)&lt;/script&gt;')->not->toContain('<script>alert(1)</script>')
        ->and($html)->toContain('&lt;img src=x onerror=alert(2)&gt;')->not->toContain('<img src=x');
});

it('never shows either token or a token file path on the pages that read the admin API', function (string $url) {
    $html = $this->get($url)->assertOk()->getContent();

    expect($html)->not->toContain(SP_ADMIN)->not->toContain(SP_VALIDATION)->not->toContain($this->dir)
        ->and($html)->not->toContain('Bearer')->not->toContain('admin-token');
})->with(['/scope-enforcer', '/scope-enforcer/profiles']);

it('names the error VM 2 answered with instead of calling it unreachable, without its message text', function () {
    $this->policies = fn () => Http::response(['error' => 'ceiling', 'detail' => 'server text that is not shown'], 503);

    $html = $this->get('/scope-enforcer/profiles')->assertOk()->getContent();

    expect($html)->toContain('answered with an error (HTTP 503, error: ceiling)')
        ->not->toContain('could not be reached')->not->toContain('server text that is not shown');
});
