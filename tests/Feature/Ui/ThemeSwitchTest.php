<?php

use Illuminate\Foundation\Testing\RefreshDatabase;

uses(RefreshDatabase::class);

it('offers the light/dark switch on the sign-in page and inside the app', function () {
    $login = $this->get('/login')->assertOk()->getContent();
    expect($login)->toContain('class="theme-toggle is-floating" data-theme-toggle hidden')->toContain('/js/theme.js');

    signIn();
    $app = $this->get('/recon')->assertOk()->getContent();
    expect($app)->toContain('class="theme-toggle" data-theme-toggle hidden')->toContain('/js/theme.js')
        // applied before the first paint, so not deferred
        ->not->toMatch('#theme\.js"\s+defer#');
});

it('keeps the original logo on light pages and only puts a navy shadow behind it', function () {
    $css = file_get_contents(public_path('css/app.css'));
    expect($css)->toContain(':root[data-theme="light"] .welcome-logo, :root[data-theme="light"] .auth-logo')
        ->toContain('drop-shadow(3px 4px 3px var(--logo-shadow))')->not->toContain('background: #122044');

    expect($this->get('/login')->assertOk()->getContent())->not->toContain('-light.png');
    signIn();
    expect($this->get('/recon')->assertOk()->getContent())->not->toContain('-light.png');
});

it('only changes colours in light mode and keeps the sidebar navy', function () {
    $css = file_get_contents(public_path('css/app.css'));

    expect($css)->toContain(':root[data-theme="light"] {')->toContain(':root[data-theme="light"] .sidebar {')
        ->toContain('--text: #14213D');

    $js = file_get_contents(public_path('js/theme.js'));
    expect($js)->toContain('shellseek.theme')->not->toContain('fetch(')->not->toContain('.submit(');
});
