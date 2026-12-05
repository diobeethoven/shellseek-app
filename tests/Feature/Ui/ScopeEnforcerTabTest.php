<?php

use App\Models\ActivityLog;
use App\Models\User;
use App\Services\History\DecisionSummary;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Promise\Create;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Sleep;

uses(RefreshDatabase::class);

/*
| The read-only "Scope Enforcer" tab: Status, Known tools, Decision summary,
| Profiles. VM 2 health is faked, rows are inserted directly, secrets are DUMMY
| values in temporary files. No network, no process.
*/

const SET_URL = 'http://enforcer.test';
const SET_TOKEN = 'fake-tab-token-NeverShowMe-987654';
const SET_SIGNING = 'dummy-signing-secret-NeverShowMe-555';
const SET_ADMIN_TOKEN = 'fake-admin-token-NeverShowMe-246810';
const SET_PAGES = ['/scope-enforcer', '/scope-enforcer/tools', '/scope-enforcer/decisions', '/scope-enforcer/profiles'];

function setRow(array $o = [], ?User $owner = null): ActivityLog
{
    return ownedBy(ActivityLog::create(array_replace([
        'instruction' => 'scan port 80 on 10.99.99.1',
        'stage' => 'validate',
        'outcome' => 'denied',
        'request_id' => 'REQ-'.bin2hex(random_bytes(6)),
        'tool' => 'nmap',
        'action' => 'service_detection',
        'target' => '10.99.99.1',
        'parameters' => ['-sV', '-p', '80'],
        'decision' => 'DENY',
        'risk_level' => 'HIGH',
        'execution_allowed' => false,
        'reasons' => ['reason one'],
        'policy_version' => '2.1.0',
        'origin' => 'backend',
    ], $o)), $owner);
}

beforeEach(function () {
    $this->user = signIn();
    Sleep::fake();

    $this->dir = sys_get_temp_dir().'/shellseek-tab-test-'.bin2hex(random_bytes(6));
    mkdir($this->dir, 0700);
    file_put_contents($this->dir.'/token', SET_TOKEN);
    chmod($this->dir.'/token', 0600);
    file_put_contents($this->dir.'/admin-token', SET_ADMIN_TOKEN);
    chmod($this->dir.'/admin-token', 0600);
    $this->signingDir = useSigningSecret(SET_SIGNING);
    config([
        'scope_enforcer.base_url' => SET_URL,
        'scope_enforcer.token_file' => $this->dir.'/token',
        'scope_enforcer.admin_token_file' => $this->dir.'/admin-token',
        'llm.base_url' => 'http://127.0.0.1:11434',
    ]);

    $this->health = fn () => Http::response(['status' => 'ok'], 200);
    $sha = str_repeat('a', 64);
    Http::fake([
        'enforcer.test/admin/v1/active' => fn () => Http::response([
            'pointer' => ['profile_id' => 'standard-2', 'version' => '2.1.0', 'sha256' => $sha, 'activated_by' => 'cli-init', 'activated_at' => '2026-11-29T11:42:53.359Z', 'reason' => 'initial import'],
            'runtime' => ['state' => 'ok', 'profile_id' => 'standard-2', 'version' => '2.1.0', 'sha256' => $sha],
        ]),
        'enforcer.test/admin/v1/policies' => fn () => Http::response(['versions' => [
            ['profile_id' => 'standard-1', 'version' => '1.0.0', 'state' => 'inactive', 'ever_active' => false, 'sha256' => str_repeat('b', 64), 'size' => 822875, 'created_at' => '2026-11-29T11:42:53.317Z', 'created_by' => 'cli-init'],
            ['profile_id' => 'standard-2', 'version' => '2.1.0', 'state' => 'active', 'ever_active' => true, 'sha256' => $sha, 'size' => 821644, 'created_at' => '2026-11-29T11:42:53.274Z', 'created_by' => 'cli-init'],
        ]]),
        'enforcer.test/health' => fn (Request $r) => ($this->health)($r),
        '127.0.0.1:11434/api/tags' => fn () => Http::response(['models' => [['name' => 'deepseek-coder:6.7b']]], 200),
    ]);
});

afterEach(function () {
    @unlink($this->dir.'/token');
    @unlink($this->dir.'/admin-token');
    @rmdir($this->dir);
    removeSigningSecret($this->signingDir);
});

// ------------------------------------------------------------------ access

it('requires a signed-in account on every page', function (string $url) {
    Auth::logout();

    $this->get($url)->assertRedirect(route('login'));
})->with(SET_PAGES);

it('shows every page with the main navigation entry', function (string $url) {
    $html = $this->get($url)->assertOk()->getContent();

    expect($html)->toContain('data-nav="Scope Enforcer"')->toContain('aria-label="Scope Enforcer sections"')
        ->and($html)->toContain('>Overview</a>')->toContain('>Tool catalog</a>')->toContain('>Decisions</a>')->toContain('>Profiles</a>');
})->with(SET_PAGES);

// The Profiles page is different since the admin write routes exist (POST /scope-enforcer/profiles is the upload):
// it is covered in ScopeEnforcerProfilesTest (normal account: 403, nothing sent).
it('has no write routes on the status, tools and decisions pages: every non-GET request is 404 or 405', function (string $url, string $method) {
    expect($this->call($method, $url)->getStatusCode())->toBeIn([404, 405]);
})->with(array_merge(...array_map(
    fn ($url) => array_map(fn ($m) => [$url, $m], ['POST', 'PUT', 'PATCH', 'DELETE']),
    array_values(array_diff(SET_PAGES, ['/scope-enforcer/profiles', '/scope-enforcer/profiles/guide'])),
)));

it('contains no form and no button that could change anything', function (string $url) {
    $html = $this->get($url)->assertOk()->getContent();
    $main = substr($html, (int) strpos($html, '<main'), null);

    // the only form on the page is the logout form of the shared layout (outside <main>)
    expect($main)->not->toContain('<form')->not->toContain('<input')->not->toContain('<textarea');
})->with(SET_PAGES);

// ----------------------------------------------------- VM 2 down is not a 500

it('still renders every page when VM 2 is down or answers garbage, as fail-closed', function (string $url, string $mode) {
    $this->health = match ($mode) {
        'refused' => fn (Request $r) => Create::rejectionFor(new ConnectException('refused', $r->toPsrRequest(), null, ['errno' => 7])),
        'unavailable' => fn () => Http::response(['status' => 'unavailable'], 503),
        'garbage' => fn () => Http::response('<<not json>>', 200),
        'server error' => fn () => Http::response('boom', 500),
    };

    $html = $this->get($url)->assertOk()->getContent();

    if ($url === '/scope-enforcer') {
        expect($html)->toContain('Fail-closed mode: always on')->toContain('treated as DENY')
            ->and($html)->not->toContain('id="se-state">Healthy');
    }
})->with(SET_PAGES)->with(['refused', 'unavailable', 'garbage', 'server error']);

it('shows a healthy Scope Enforcer on the status page', function () {
    $html = $this->get('/scope-enforcer')->assertOk()->getContent();

    expect($html)->toContain('id="se-state">Healthy')->toContain('enforcer.test')
        ->and($html)->not->toContain('cannot be reached'); // the unreachable banner is absent
});

// ------------------------------------------------------------------- status

it('labels the policy version as the last one seen and not as the active policy', function () {
    setRow(['policy_version' => '2.0.2', 'created_at' => now()->subDay()]);
    setRow(['policy_version' => '2.1.0']);
    setRow(['policy_version' => '9.9.9'], User::factory()->create()); // another account: not shown

    $html = $this->get('/scope-enforcer')->assertOk()->getContent();

    expect($html)->toContain('Last version seen')->toContain('not an official')->toContain('active policy')
        ->and($html)->toContain('id="policy-version" class="mono">2.1.0')
        ->and($html)->not->toContain('9.9.9')->not->toContain('2.0.2');
});

it('says none yet when there is no validation, and shows the switch as active or inactive only', function (bool $enabled, string $label) {
    config(['execution.enabled' => $enabled]);

    $html = $this->get('/scope-enforcer')->assertOk()->getContent();

    expect($html)->toContain('id="policy-version" class="mono">none yet')->toContain('id="last-validation">none yet')
        ->and($html)->toContain('id="switch-state">'.$label.'<')
        ->and($html)->not->toContain('EXECUTION_ENABLED');
})->with([[true, 'Active'], [false, 'Inactive']]);

// -------------------------------------------------------------------- tools

it('lists tool, action and target kind but never the binary path, timeout, package or hint', function () {
    config(['tools.ping.binary' => '/nonexistent/ping']);

    $html = $this->get('/scope-enforcer/tools')->assertOk()->getContent();

    expect($html)->toContain("application's tool catalog")->toContain('not a policy')
        ->and($html)->toContain('connectivity_check')->toContain('local_info')->toContain('trace_path')->toContain('service_detection')
        ->and($html)->not->toContain('/usr/bin')->not->toContain('/usr/sbin')->not->toContain('/nonexistent')
        ->and($html)->not->toContain('Use action "service_detection"')->not->toContain('Always include')
        ->and($html)->not->toContain('iputils-ping')->not->toContain('bind9-dnsutils')->not->toContain('--version');
    expect(preg_match('#<td class="mono">ping</td>.*?<td>no</td>#s', $html))->toBe(1) // missing binary shown as "no" only
        ->and(preg_match('#<td class="mono">nmap</td>.*?<td>yes</td>#s', $html))->toBe(1);
});

// ---------------------------------------------------------------- decisions

// Negative page assertions use markers with a hyphen: the page holds random text (the CSRF token), and a short
// alphanumeric marker such as "R9" shows up in it by chance in about 0.7% of renders.
function setSeedHistory(): User
{
    $other = User::factory()->create();
    setRow(['decision' => 'ALLOW', 'tool' => 'nmap', 'reasons' => [], 'created_at' => now()->subHour()]);
    setRow(['decision' => 'ALLOW', 'tool' => 'nmap', 'reasons' => [], 'created_at' => now()->subHour()]);
    setRow(['decision' => 'WARNING', 'tool' => 'nmap', 'reasons' => ['R1'], 'created_at' => now()->subDays(3)]);
    setRow(['decision' => 'DENY', 'tool' => 'whois', 'reasons' => ['R2', 'R1'], 'created_at' => now()->subDays(3)]);
    setRow(['decision' => 'DENY', 'tool' => 'whois', 'reasons' => ['R2'], 'created_at' => now()->subDays(10)]);
    setRow(['decision' => 'DENY', 'tool' => 'nmap', 'reasons' => ['R2'], 'created_at' => now()->subMinutes(30)]);
    setRow(['decision' => null, 'tool' => null, 'reasons' => null, 'outcome' => 'llm_failed', 'created_at' => now()->subHour()]); // never reached VM 2
    setRow(['decision' => 'ALLOW', 'tool' => 'nmap', 'reasons' => [], 'archived_at' => now()]); // archived: excluded
    setRow(['decision' => 'DENY', 'tool' => 'whois', 'reasons' => ['other-account-reason']], $other); // another account: excluded

    return $other;
}

it('counts decisions per period, per tool and the top reasons from the own, non-archived history', function () {
    setSeedHistory();

    $summary = $this->get('/scope-enforcer/decisions')->assertOk()->viewData('summary');

    expect($summary['windows']['24h'])->toBe(['ALLOW' => 2, 'WARNING' => 0, 'DENY' => 1, 'none' => 1, 'total' => 4])
        ->and($summary['windows']['7d'])->toBe(['ALLOW' => 2, 'WARNING' => 1, 'DENY' => 2, 'none' => 1, 'total' => 6])
        ->and($summary['windows']['all'])->toBe(['ALLOW' => 2, 'WARNING' => 1, 'DENY' => 3, 'none' => 1, 'total' => 7])
        ->and($summary['tools'])->toBe([
            ['tool' => 'nmap', 'ALLOW' => 2, 'WARNING' => 1, 'DENY' => 1, 'none' => 0, 'total' => 4],
            ['tool' => 'whois', 'ALLOW' => 0, 'WARNING' => 0, 'DENY' => 2, 'none' => 0, 'total' => 2],
        ])
        ->and($summary['tools_hidden'])->toBe(0)
        ->and($summary['reasons'])->toBe([['reason' => 'R2', 'total' => 3], ['reason' => 'R1', 'total' => 2]]);
});

it('renders those numbers on the page', function () {
    setSeedHistory();

    $html = $this->get('/scope-enforcer/decisions')->assertOk()->getContent();

    expect(preg_match('#data-window="all">\s*<td>All</td>\s*<td>2</td>\s*<td>1</td>\s*<td>3</td>\s*<td>1</td>\s*<td>7</td>#', $html))->toBe(1)
        ->and(preg_match('#data-window="24h">\s*<td>Last 24 hours</td>\s*<td>2</td>\s*<td>0</td>\s*<td>1</td>\s*<td>1</td>\s*<td>4</td>#', $html))->toBe(1)
        ->and($html)->toContain('R2')->not->toContain('other-account-reason');
});

it('shows an account only its own decisions', function () {
    $other = setSeedHistory();
    signIn($other);

    $summary = $this->get('/scope-enforcer/decisions')->assertOk()->viewData('summary');

    expect($summary['windows']['all']['total'])->toBe(1) // only the row seeded for that other account
        ->and($summary['windows']['all']['DENY'])->toBe(1)
        ->and($summary['reasons'])->toBe([['reason' => 'other-account-reason', 'total' => 1]]);
});

it('shows empty states when there is no history', function () {
    $html = $this->get('/scope-enforcer/decisions')->assertOk()->getContent();

    expect($html)->toContain('No requests with a tool yet.')->toContain('No reasons recorded yet.')
        ->and(app(DecisionSummary::class)->for($this->user)['windows']['all']['total'])->toBe(0)
        ->and(app(DecisionSummary::class)->for(null)['reasons'])->toBe([]);
});

it('caps the per-tool list and says how many tools are hidden', function () {
    foreach (range(1, DecisionSummary::TOP_TOOLS + 3) as $i) {
        setRow(['tool' => 'tool'.str_pad((string) $i, 2, '0', STR_PAD_LEFT), 'reasons' => []]);
    }

    $summary = app(DecisionSummary::class)->for($this->user);

    expect($summary['tools'])->toHaveCount(DecisionSummary::TOP_TOOLS)->and($summary['tools_hidden'])->toBe(3);
});

// ---------------------------------------------------------- escaping, secrets

it('escapes reasons, tools and policy versions that contain markup', function () {
    config(['tools.<img src=x onerror=alert(9)>' => ['action' => '<script>alert(2)</script>', 'target' => '<i>t</i>', 'binary' => '/usr/bin/env', 'timeout' => 1]]);
    setRow(['tool' => '<script>alert(1)</script>', 'reasons' => ['<script>alert(1)</script>'], 'policy_version' => '<script>alert(3)</script>']);

    $decisions = $this->get('/scope-enforcer/decisions')->assertOk()->getContent();
    $tools = $this->get('/scope-enforcer/tools')->assertOk()->getContent();
    $status = $this->get('/scope-enforcer')->assertOk()->getContent();

    expect($decisions)->toContain('&lt;script&gt;alert(1)&lt;/script&gt;')->not->toContain('<script>alert(1)</script>')
        ->and($tools)->toContain('&lt;script&gt;alert(2)&lt;/script&gt;')->not->toContain('<script>alert(2)</script>')
        ->and($tools)->toContain('&lt;img src=x onerror=alert(9)&gt;')->not->toContain('<img src=x')
        ->and($status)->toContain('&lt;script&gt;alert(3)&lt;/script&gt;')->not->toContain('<script>alert(3)</script>');
});

it('never shows a token, a signing secret, a secret file path, a binary path or .env', function (string $url) {
    setRow();

    $html = $this->get($url)->assertOk()->getContent();

    expect($html)->not->toContain(SET_TOKEN)->not->toContain(SET_SIGNING)->not->toContain(SET_ADMIN_TOKEN)
        ->and($html)->not->toContain('admin-token')->not->toContain('se_admin_token')
        ->and($html)->not->toContain($this->dir)->not->toContain($this->signingDir)
        ->and($html)->not->toContain('se_token')->not->toContain('se_signing_secret')
        ->and($html)->not->toContain('/usr/bin')->not->toContain('/usr/sbin')->not->toContain('.env')
        ->and($html)->not->toContain('Bearer')->not->toContain('SIGNING_SECRET')->not->toContain('API_SECRET');
})->with(SET_PAGES);

// ----------------------------------------------------------------- profiles

it('shows the profiles page as read-only, with no control that could change anything', function () {
    $html = $this->get('/scope-enforcer/profiles')->assertOk()->getContent();
    $main = substr($html, (int) strpos($html, '<main'), null); // the layout's logout form is outside <main>

    expect($html)->toContain('Active profile (official)')->toContain('This page only reads')
        ->and($main)->not->toContain('<form')->not->toContain('<button')->not->toContain('<input');
});

// ------------------------------------------------------------ profile metadata

it('shows the last profile seen, and "not available" for older rows', function () {
    $html = $this->get('/scope-enforcer')->assertOk()->getContent();
    expect($html)->toContain('id="profile-id" class="mono">none yet');

    setRow(['policy_version' => '2.0.2', 'profile_id' => null, 'policy_sha256' => null]);
    $html = $this->get('/scope-enforcer')->assertOk()->getContent();
    expect($html)->toContain('id="profile-id" class="mono">not available');

    setRow(['policy_version' => '2.1.0', 'profile_id' => 'standard-2', 'policy_sha256' => '2a003c36acd9'.str_repeat('0', 52)]);
    $html = $this->get('/scope-enforcer')->assertOk()->getContent();
    expect($html)->toContain('id="profile-id" class="mono">standard-2')->toContain('sha256 2a003c36acd9…')
        ->and($html)->toContain('not an official');
});

it('counts decisions per profile with the older rows in a not-available bucket', function () {
    $other = User::factory()->create();
    setRow(['decision' => 'ALLOW', 'profile_id' => 'standard-2']);
    setRow(['decision' => 'ALLOW', 'profile_id' => 'standard-2']);
    setRow(['decision' => 'DENY', 'profile_id' => 'standard-2']);
    setRow(['decision' => 'WARNING', 'profile_id' => 'standard-1']);
    setRow(['decision' => 'DENY', 'profile_id' => null]);
    setRow(['decision' => null, 'tool' => null, 'profile_id' => null, 'outcome' => 'llm_failed']);
    setRow(['decision' => 'DENY', 'profile_id' => 'custom-9'], $other); // another account: excluded
    setRow(['decision' => 'ALLOW', 'profile_id' => 'standard-2', 'archived_at' => now()]); // archived: excluded

    $response = $this->get('/scope-enforcer/decisions')->assertOk();
    $profiles = $response->viewData('summary')['profiles'];

    expect($profiles)->toBe([
        ['profile' => 'standard-1', 'ALLOW' => 0, 'WARNING' => 1, 'DENY' => 0, 'none' => 0, 'total' => 1],
        ['profile' => 'standard-2', 'ALLOW' => 2, 'WARNING' => 0, 'DENY' => 1, 'none' => 0, 'total' => 3],
        ['profile' => null, 'ALLOW' => 0, 'WARNING' => 0, 'DENY' => 1, 'none' => 1, 'total' => 2],
    ]);
    $html = $response->getContent();
    expect($html)->toContain('By policy profile')->toContain('standard-2')->toContain('not available')->not->toContain('custom-9');
});

it('escapes a profile id that contains markup', function () {
    setRow(['profile_id' => '<script>alert(5)</script>', 'policy_version' => '2.1.0']);

    foreach (['/scope-enforcer', '/scope-enforcer/decisions'] as $url) {
        $html = $this->get($url)->assertOk()->getContent();
        expect($html)->toContain('&lt;script&gt;alert(5)&lt;/script&gt;')->not->toContain('<script>alert(5)</script>');
    }
});

