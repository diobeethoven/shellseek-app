<?php

namespace App\Console\Commands;

class RevokeAdmin extends SetUserAdmin
{
    protected $signature = 'shellseek:admin-revoke {username}';

    protected $description = 'Remove the admin flag from a ShellSeek account';

    protected function admin(): bool
    {
        return false;
    }
}
