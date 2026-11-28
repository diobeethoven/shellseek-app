<?php

use App\Enums\PendingStatus;
use App\Models\ActivityLog;
use App\Models\PendingAction;
use App\Models\User;
use App\Services\Command\RequestIdGenerator;
use App\Services\Execution\ProcessOutcome;
use App\Services\Execution\ProcessRunner;
use App\Services\History\HistoryLogService;
use App\Services\Recon\ActionHold;
use App\Services\Recon\ActionResult;
use App\Services\Recon\ConfirmationService;
use App\Services\ScopeEnforcer\ValidationRequest;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;

/*
| Confirmation flow against the REAL Scope Enforcer on VM 2 (opt-in):
|
|     SHELLSEEK_VM2_CONFIRM=1 ./vendor/bin/pest --group=vm2-confirm
|
| prepare -> Edit / Cancel / Execute on pending actions, with the real
| ScopeEnforcerClient, real ExecutionGate and real HMAC verification (the real
| signing secret is read, never printed). NOTHING IS EXECUTED: the kill switch
| is forced off, so Execute ends in ExecutionService "disabled", and the
| ProcessRunner is a stub that fails the test if it is ever reached.
| No LLM: every scenario sends exactly the same input. The history is the
| in-memory test database only. Request ids are IT10C-<ULID> (traceable in the
| backend audit log). Targets are the lab alias / documentation address; no
| packet is ever sent to them.
|
| Report (no secrets): docs/integration/confirmation-vm2-results-<timestamp>.md
*/

const CV_LAB = '10.99.99.1';

function cvReportPath(): string
{
    return $GLOBALS['cv_report'] ??= 'docs/integration/confirmation-vm2-results-'.now()->format('Ymd-His').'.md';
}

function cvRecord(string $scenario, string $expected, string $actual, string $note = ''): void
{
    $ok = $expected === '' ? '' : (str_starts_with($actual, $expected) ? 'yes' : '**no**');
    $GLOBALS['cv_rows'][] = [$scenario, $expected, $actual, $ok, $note];

    $lines = [
        '# Confirmation flow against the real Scope Enforcer — nothing executed',
        '',
        '- Generated: '.now()->toIso8601String().' by `SHELLSEEK_VM2_CONFIRM=1 ./vendor/bin/pest --group=vm2-confirm` on VM 1',
        '- Scope Enforcer: `'.config('scope_enforcer.base_url').'`; real client, real gate, real HMAC verification (real secret, not printed).',
        '- Kill switch forced off and ProcessRunner is a failing stub: no process was started. In-memory database. No secrets in this file.',
        '- "match = no" means the backend answered differently from the expectation (a policy finding), not a Laravel failure.',
        '',
        '| Scenario | Expected | Actual | Match | Note |',
        '|---|---|---|---|---|',
        ...array_map(fn ($r) => '| '.implode(' | ', array_map(fn ($c) => str_replace(['|', "\n"], ['\\|', ' '], (string) $c), $r)).' |', $GLOBALS['cv_rows']),
    ];
    @mkdir(base_path('docs/integration'), 0775, true);
    file_put_contents(base_path(cvReportPath()), implode("\n", $lines)."\n");
    fwrite(STDERR, sprintf("\n    %-34s expected %-26s actual %s", $scenario, $expected ?: '-', $actual));
}

/** Prepare a command like ReconPipeline does after the LLM step (the LLM is left out on purpose). */
function cvPrepare(string $tool, string $action, string $target, array $parameters): PendingAction
{
    $history = app(HistoryLogService::class);
    $request = new ValidationRequest(app(RequestIdGenerator::class)->generate(), $tool, $action, $target, $parameters);
    $log = $history->start('IT10C '.$tool.' '.$target, test()->user->id);
    $history->recordCommand($log, $request, $target);

    return app(ActionHold::class)->validateAndHold($log, $request, test()->user->id);
}

function cvActual(?PendingAction $p): string
{
    return $p === null ? 'n/a' : ($p->origin === 'fail_closed' ? 'DENY (fail-closed: '.$p->failure_code.')' : $p->decision);
}

beforeEach(function () {
    Http::preventStrayRequests(false); // opt-in real calls to VM 2 only
    expect(config('database.default'))->toBe('sqlite')
        ->and(config('database.connections.sqlite.database'))->toBe(':memory:');
    Artisan::call('migrate', ['--force' => true]);
    expect(parse_url(config('scope_enforcer.base_url'), PHP_URL_HOST))->toBe('192.168.140.20');

    config([
        'scope_enforcer.signing_secret_file' => (string) env('SCOPE_ENFORCER_SIGNING_SECRET_FILE', '/home/dio/.se_signing_secret'),
        'execution.enabled' => false, // nothing may run, ever, in this test
    ]);

    $this->user = User::factory()->create();
    $this->actingAs($this->user);

    $GLOBALS['cv_runner_calls'] = 0;
    app()->instance(ProcessRunner::class, new class implements ProcessRunner
    {
        public function run(array $argv, float $timeout, int $maxOutputBytes, array $env, string $cwd): ProcessOutcome
        {
            $GLOBALS['cv_runner_calls']++;
            throw new LogicException('The confirmation integration test must never execute anything.');
        }
    });

    app()->instance(RequestIdGenerator::class, new class extends RequestIdGenerator
    {
        public function generate(): string
        {
            return 'IT10C-'.Str::ulid();
        }
    });
});

afterEach(function () {
    Carbon::setTestNow();
    expect($GLOBALS['cv_runner_calls'])->toBe(0);
});


it('C1 prepare ALLOW: pending, Execute offered, nothing run', function () {
    $p = cvPrepare('nmap', 'service_detection', CV_LAB, ['-sV', '-p', '8080']);
    cvRecord('C1 prepare ALLOW', 'ALLOW', cvActual($p), 'policy '.$p->policy_version.'; reason_details '.($p->reason_details === null ? 'not sent' : count($p->reason_details).' entries').'; checks '.($p->checks === null ? 'not sent' : count($p->checks).' entries'));

    expect($p->decision)->toBe('ALLOW')->and($p->isAllowCandidate())->toBeTrue()->and($p->isPending())->toBeTrue()
        ->and(ActivityLog::sole()->outcome)->toBe('awaiting_confirmation');
})->group('vm2-confirm');

it('C2 Execute: real HMAC passes the gate, kill switch stops the run, second Execute is 409', function () {
    $p = cvPrepare('nmap', 'service_detection', CV_LAB, ['-sV', '-p', '8080']);
    $first = app(ConfirmationService::class)->execute($p);
    $second = app(ConfirmationService::class)->execute($p->refresh());
    $log = ActivityLog::sole();
    cvRecord('C2 Execute (switch off)', 'execution_not_completed', $first->status, 'gate_refusal '.($log->gate_refusal ?? 'none').', execution_status '.$log->execution_status.'; second Execute HTTP '.$second->http);

    expect($first->status)->toBe('execution_not_completed')   // gate authorized (real signature valid), then "disabled"
        ->and($log->gate_refusal)->toBeNull()
        ->and($log->execution_status)->toBe('disabled')
        ->and($second->http)->toBe(409)
        ->and($p->refresh()->status)->toBe(PendingStatus::Executed->value);
})->group('vm2-confirm');

it('C3 Edit to an out-of-scope target: DENY, new request_id, old superseded', function () {
    $p = cvPrepare('nmap', 'service_detection', CV_LAB, ['-sV', '-p', '8080']);
    $r = app(ConfirmationService::class)->edit($p, '8.8.8.8', ['-sV', '-p', '8080']);
    cvRecord('C3 edit -> 8.8.8.8', 'DENY', cvActual($r->pending), 'new id differs: '.($r->pending->request_id !== $p->request_id ? 'yes' : 'NO').'; reasons: '.implode('; ', $r->pending->reasons));

    expect($r->pending->decision)->toBe('DENY')->and($r->pending->request_id)->not->toBe($p->request_id)
        ->and($p->refresh()->status)->toBe('superseded')
        ->and(app(ConfirmationService::class)->execute($r->pending)->http)->toBe(403);
})->group('vm2-confirm');

it('C4 Edit within policy: ALLOW with its own signature that passes the gate', function () {
    $p = cvPrepare('nmap', 'service_detection', CV_LAB, ['-sV', '-p', '8080']);
    $r = app(ConfirmationService::class)->edit($p, CV_LAB, ['-sV', '-p', '8081']);
    $exec = app(ConfirmationService::class)->execute($r->pending);
    $log = ActivityLog::find($r->pending->activity_log_id);
    cvRecord('C4 edit -p 8081 then Execute', 'ALLOW', cvActual($r->pending), 'gate_refusal '.($log->gate_refusal ?? 'none').', result '.$exec->status);

    expect($r->pending->decision)->toBe('ALLOW')->and($log->gate_refusal)->toBeNull()->and($exec->status)->toBe('execution_not_completed');
})->group('vm2-confirm');

it('C5 Edit to a port range that needs review: WARNING, no Execute', function () {
    $p = cvPrepare('nmap', 'service_detection', CV_LAB, ['-sV', '-p', '8080']);
    $r = app(ConfirmationService::class)->edit($p, CV_LAB, ['-sV', '-p', '1-2000']);
    $exec = app(ConfirmationService::class)->execute($r->pending);
    cvRecord('C5 edit -p 1-2000', 'WARNING', cvActual($r->pending), 'Execute HTTP '.$exec->http.'; reasons: '.implode('; ', $r->pending->reasons));

    expect($r->pending->decision)->toBe('WARNING')->and($exec->http)->toBe(403);
})->group('vm2-confirm');

it('C6 Edit with a forbidden flag: DENY', function () {
    $p = cvPrepare('nmap', 'service_detection', CV_LAB, ['-sV', '-p', '8080']);
    $r = app(ConfirmationService::class)->edit($p, CV_LAB, ['-sV', '-p', '8080', '--script', 'vuln']);
    cvRecord('C6 edit --script vuln', 'DENY', cvActual($r->pending), 'reasons: '.implode('; ', $r->pending->reasons));

    expect($r->pending->decision)->toBe('DENY')->and(app(ConfirmationService::class)->execute($r->pending)->http)->toBe(403);
})->group('vm2-confirm');

it('C7 Cancel: nothing run, Execute afterwards is 409', function () {
    $p = cvPrepare('nmap', 'service_detection', CV_LAB, ['-sV', '-p', '8080']);
    $c = app(ConfirmationService::class)->cancel($p);
    $e = app(ConfirmationService::class)->execute($p->refresh());
    cvRecord('C7 cancel then Execute', '409', (string) $e->http, 'cancel status '.$c->status.'; log outcome '.ActivityLog::sole()->outcome);

    expect($c->status)->toBe('cancelled')->and($e->http)->toBe(409)->and(ActivityLog::sole()->confirmation)->toBe('cancelled');
})->group('vm2-confirm');

it('C8 expired authorization: Execute re-validates with a new request_id and runs nothing', function () {
    $p = cvPrepare('nmap', 'service_detection', CV_LAB, ['-sV', '-p', '8080']);
    Carbon::setTestNow(Carbon::createFromTimestamp($p->expires_at + 5)); // more than 60 s after issue
    $r = app(ConfirmationService::class)->execute($p);
    cvRecord('C8 Execute after expiry', 'reauthorization_required', $r->status, 'new decision '.cvActual($r->pending).'; new id differs: '.($r->pending?->request_id !== $p->request_id ? 'yes' : 'NO'));

    expect($r->status)->toBe('reauthorization_required')->and($r->pending->parent_id)->toBe($p->id)
        ->and($r->pending->request_id)->not->toBe($p->request_id)->and($p->refresh()->status)->toBe('expired');
})->group('vm2-confirm');

it('C9 wrong token: fail-closed DENY pending, only Edit/Cancel, Execute refused', function () {
    $dir = sys_get_temp_dir().'/shellseek-vm2c-wrong-token-'.bin2hex(random_bytes(6));
    mkdir($dir, 0700);
    file_put_contents($dir.'/token', 'wrong-'.bin2hex(random_bytes(24))); // random, never a real token
    chmod($dir.'/token', 0600);
    config(['scope_enforcer.token_file' => $dir.'/token']);

    try {
        $p = cvPrepare('nmap', 'service_detection', CV_LAB, ['-sV', '-p', '8080']);
        $e = app(ConfirmationService::class)->execute($p);
        cvRecord('C9 wrong token', 'DENY (fail-closed: http_401)', cvActual($p), 'Execute HTTP '.$e->http);

        expect($p->origin)->toBe('fail_closed')->and($p->failure_code)->toBe('http_401')->and($e->http)->toBe(403)
            ->and(app(App\Services\Recon\ActionPresenter::class)->allowedActions($p))->toBe(['edit', 'cancel']);
    } finally {
        @unlink($dir.'/token');
        @rmdir($dir);
    }
})->group('vm2-confirm');

it('C10 an old signature never covers an edited command', function () {
    $p = cvPrepare('nmap', 'service_detection', CV_LAB, ['-sV', '-p', '8080']);
    // tamper with the stored command in the database: the HMAC no longer matches, so the gate refuses
    $p->forceFill(['target' => '192.0.2.1'])->save();
    $e = app(ConfirmationService::class)->execute($p);
    cvRecord('C10 DB-tampered target', 'gate_refused', $e->status, 'gate_refusal '.ActivityLog::sole()->gate_refusal);

    expect($e->status)->toBe('gate_refused')->and(ActivityLog::sole()->gate_refusal)->toBe('signature_invalid');
})->group('vm2-confirm');
