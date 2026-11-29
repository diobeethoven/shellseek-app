<?php

namespace App\Console\Commands;

class GrantAdmin extends SetUserAdmin
{
    protected $signature = 'shellseek:admin-grant {username}';

    protected $description = 'Make an active ShellSeek account an admin of the Scope Enforcer policy profiles';

    protected function admin(): bool
    {
        return true;
    }
}
