<?php

namespace App\Services\Recon;

/**
 * Human approval of WARNING decisions is switched on (WARNING_APPROVAL_ENABLED=true).
 *
 * This only OFFERS the "Continue" step. The approval itself can only come from the Scope Enforcer (a signed
 * auth_version 3 authorization) and still has to pass the ExecutionGate; nothing here approves or executes.
 */
final class EnabledWarningApproval implements WarningApprovalPolicy
{
    public function isEnabled(): bool
    {
        return true;
    }
}
