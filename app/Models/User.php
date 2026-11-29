<?php

namespace App\Models;

use Database\Factories\UserFactory;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;

/**
 * Local application account. For reconnaissance and logs every account is equal and
 * sees only its own activity; it must be activated on VM 1
 * (`php artisan shellseek:user-activate <username>`). Since 2026-11-29 an account may also be
 * an admin (`php artisan shellseek:admin-grant <username>`), solely to manage Scope Enforcer
 * policy profiles: it gives NO access to other accounts' logs. Accounts control access
 * to this web app only; the Scope Enforcer still checks every command and no
 * account data is ever sent to it.
 */
class User extends Authenticatable
{
    /** @use HasFactory<UserFactory> */
    use HasFactory, Notifiable;

    /**
     * Mass assignable: only what the registration form may set. is_active is
     * deliberately NOT here; it is changed only by the artisan commands.
     *
     * @var list<string>
     */
    protected $fillable = [
        'name',
        'username',
        'password',
    ];

    /**
     * @var list<string>
     */
    protected $hidden = [
        'password',
        'remember_token',
    ];

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'password' => 'hashed',
            'is_active' => 'boolean',
            'is_admin' => 'boolean',
        ];
    }

    /** Admin of the policy-profile pages only. Never mass-assignable; set by artisan on VM 1. */
    public function isAdmin(): bool
    {
        return $this->is_admin === true;
    }

    /** Inactive accounts (not yet activated, or deactivated) cannot sign in. */
    public function isActiveAccount(): bool
    {
        return $this->is_active === true;
    }

    /** @return HasMany<ActivityLog, $this> */
    public function activityLogs(): HasMany
    {
        return $this->hasMany(ActivityLog::class);
    }
}
