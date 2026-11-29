<?php

namespace App\Services\Recon;

/**
 * Switch for the human-approval flow of WARNING decisions (phase 4).
 *
 * A WARNING can only ever be executed with a valid signed approval from the
 * Scope Enforcer (auth_version 3, kind "approval"), which it issues only after
 * a human chose to continue. It must still pass the ExecutionGate; this
 * switch never executes anything on its own. Off by default.
 */
interface WarningApprovalPolicy
{
    public function isEnabled(): bool;
}
