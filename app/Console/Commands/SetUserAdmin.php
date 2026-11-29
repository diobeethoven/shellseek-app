<?php

namespace App\Console\Commands;

use App\Models\User;
use Illuminate\Console\Command;

/**
 * VM 1 only: grant or revoke the admin flag. There is no web page for this: whoever has a
 * shell on VM 1 decides who may manage Scope Enforcer policy profiles. The flag gives no
 * access to other accounts' logs. Only an active account can be made admin.
 */
abstract class SetUserAdmin extends Command
{
    abstract protected function admin(): bool;

    public function handle(): int
    {
        $username = mb_strtolower(trim((string) $this->argument('username')));
        $user = User::query()->where('username', $username)->first();

        if ($user === null) {
            $this->error("No account with username \"{$username}\". See: php artisan shellseek:users");

            return self::FAILURE;
        }

        if ($this->admin() && ! $user->isActiveAccount()) {
            $this->error("\"{$user->username}\" is not active. Activate it first: php artisan shellseek:user-activate {$user->username}");

            return self::FAILURE;
        }

        if ($user->isAdmin() === $this->admin()) {
            $this->info("\"{$user->username}\" is already ".($this->admin() ? 'an admin' : 'a normal user').'.');

            return self::SUCCESS;
        }

        $user->forceFill(['is_admin' => $this->admin()])->save();
        $this->info("\"{$user->username}\" is now ".($this->admin() ? 'an admin (policy profiles only)' : 'a normal user').'.');

        return self::SUCCESS;
    }
}
