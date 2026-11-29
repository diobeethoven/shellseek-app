<?php

namespace App\Services\Execution;

use App\Services\ScopeEnforcer\ApprovalGrant;
use App\Services\ScopeEnforcer\ValidationRequest;

/**
 * Verifies the Scope Enforcer's signed approval of a WARNING (auth_version 3, kind "approval") over the command that
 * is about to run. Separate from SignatureVerifier on purpose: an approval can never be checked as an ALLOW, and an
 * ALLOW authorization can never be checked as an approval. Anything other than Valid blocks execution.
 */
interface ApprovalSignatureVerifier
{
    public function verifyApproval(ValidationRequest $command, ApprovalGrant $grant): SignatureCheck;
}
