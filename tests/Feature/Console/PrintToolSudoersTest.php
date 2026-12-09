<?php

use Illuminate\Support\Facades\Artisan;

it('prints sudoers lines for exactly the catalogued packages and writes nothing', function () {
    $this->artisan('shellseek:tool-sudoers', ['--user' => 'dio'])
        ->expectsOutputToContain('dio ALL=(root) NOPASSWD: /usr/bin/apt-get install -y --no-install-recommends nmap')
        ->expectsOutputToContain('Nothing was written by this command.')
        ->assertSuccessful();

    $out = Artisan::output();
    foreach (explode("\n", $out) as $line) {
        if (str_contains($line, 'NOPASSWD')) {
            expect($line)->toMatch('#^dio ALL=\(root\) NOPASSWD: /usr/bin/apt-get install -y --no-install-recommends [a-z0-9][a-z0-9+.\-]*$#');
        }
    }
});

it('refuses an invalid user name', function () {
    $this->artisan('shellseek:tool-sudoers', ['--user' => 'dio; rm -rf /'])->assertFailed();
});
