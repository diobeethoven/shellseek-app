<?php

use App\Models\ActivityLog;
use Illuminate\Foundation\Testing\RefreshDatabase;

uses(RefreshDatabase::class);

beforeEach(fn () => signIn());

function salRow(string $outcome, ?int $exit = null): ActivityLog
{
    return ownedBy(ActivityLog::create([
        'instruction' => 'scan port 80', 'stage' => 'done', 'outcome' => $outcome, 'exit_code' => $exit,
        'request_id' => 'SAL-'.bin2hex(random_bytes(6)),
    ]));
}

it('puts Sal on the Recon Workspace only, inline, decorative and hidden without JavaScript', function () {
    $html = $this->get('/recon')->assertOk()->getContent();

    foreach (['sirip', 'wajah', 'mata-buka', 'mata-tutup', 'kaki-kiri', 'kaki-kanan', 'mutiara'] as $part) {
        expect($html)->toContain('id="'.$part.'"');
    }
    expect($html)->toContain('data-sal-sleep-ms="180000" aria-hidden="true" hidden')
        ->toContain('/css/sal.css')->toContain('/js/sal.js')
        ->not->toContain('tabindex');

    $this->get('/history')->assertOk()->assertDontSee('data-sal', false);
});

it('tells Sal how the shown request ended', function (string $outcome, ?int $exit, string $status) {
    $this->get('/recon/'.salRow($outcome, $exit)->id)->assertOk()
        ->assertSee('data-sal data-sal-status="'.$status.'"', false);
})->with([
    'executed' => ['executed', 0, 'done'],
    'executed with an error exit' => ['executed', 1, 'error'],
    'waiting for confirmation' => ['awaiting_confirmation', null, 'done'],
    'denied' => ['denied', null, 'error'],
    'fail closed' => ['fail_closed', null, 'error'],
    'warning held' => ['warning', null, ''],
    'execution switched off' => ['execution_disabled', null, ''],
]);

it('ships the supplied sprite and keeps the script passive', function () {
    expect(file_get_contents(public_path('images/sal.svg')))->toContain('viewBox="0 -4 24 26"');

    $js = file_get_contents(public_path('js/sal.js'));
    expect($js)->toContain('prefers-reduced-motion: reduce')->toContain('visibilitychange')
        ->not->toContain('fetch(')->not->toContain('XMLHttpRequest')
        ->not->toContain('.submit(')->not->toContain('requestSubmit')->not->toContain('.focus(');

    expect(file_get_contents(public_path('css/sal.css')))->toContain('pointer-events: none')
        ->toContain('.sal.is-swimming #sirip rect')
        ->toContain('prefers-reduced-motion: reduce')->not->toContain('gradient')->not->toContain('box-shadow');
});
