<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * Local record of one admin action on the Scope Enforcer policy profiles. Written by PolicyProfileController
 * only; never mass-assignable identity (user_id is set explicitly).
 */
class PolicyAdminAction extends Model
{
    protected $guarded = ['id', 'user_id'];

    /** @return BelongsTo<User, $this> */
    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }
}
