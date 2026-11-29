<?php

namespace App\Services\Execution;

use App\Services\ScopeEnforcer\ApprovalGrant;
use App\Services\ScopeEnforcer\Authorization;
use App\Services\ScopeEnforcer\Decision;
use App\Services\ScopeEnforcer\ScopeEnforcerClient;
use App\Services\ScopeEnforcer\ValidationRequest;
use App\Services\ScopeEnforcer\ValidationResult;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Throwable;

/**
 * Last checkpoint before execution. Produces an AuthorizedCommand only if:
 *
 *  1. the decision came from the backend, is ALLOW, execution_allowed is
 *     true and a signed authorization is present;
 *  2. the command to execute is identical to the validated one
 *     (request_id, tool, action, target, parameters incl. order);
 *  3. the authorization uses HMAC-SHA256, lives <= 60 s, is not issued in
 *     the future (beyond clock skew) and has not expired;
 *  4. the SignatureVerifier reports a valid signature over that command;
 *  5. the authorization has not been used before (one-time use).
 *
 * A WARNING that a human chose to continue is checked by authorizeApproved(): the Scope Enforcer's signed approval
 * (auth_version 3, kind "approval") is verified over the same kind of binding (command, request, lifetime, signature,
 * single use). An approval is never accepted by authorize() and an ALLOW never by authorizeApproved().
 *
 * This class makes no scope decision: it only verifies that the backend's
 * ALLOW is authentic, current and bound to exactly this command.
 */
final class ExecutionGate
{
    public function __construct(
        private readonly SignatureVerifier $verifier,
        private readonly Config $config,
        private readonly ?ApprovalSignatureVerifier $approvalVerifier = null,
    ) {}

    public function authorize(
        ValidationRequest $validated,
        ValidationResult $result,
        ValidationRequest $toExecute,
    ): GateDecision {
        try {
            return $this->check($validated, $result, $toExecute);
        } catch (Throwable) {
            return GateDecision::refused(GateRefusal::Unexpected);
        }
    }

    private function check(ValidationRequest $validated, ValidationResult $result, ValidationRequest $toExecute): GateDecision
    {
        // 1. decision
        if ($result->origin !== ValidationResult::ORIGIN_BACKEND) {
            return GateDecision::refused(GateRefusal::NotBackendDecision);
        }
        if ($result->decision !== Decision::Allow) {
            return GateDecision::refused(GateRefusal::NotAllow);
        }
        if ($result->executionAllowed !== true) {
            return GateDecision::refused(GateRefusal::ExecutionNotAllowed);
        }
        $auth = $result->authorization;
        if ($auth === null || $result->policyVersion === null) {
            return GateDecision::refused(GateRefusal::MissingAuthorization);
        }

        // 2. binding to the exact command
        if ($result->requestId !== $validated->requestId || $toExecute->requestId !== $validated->requestId) {
            return GateDecision::refused(GateRefusal::RequestIdMismatch);
        }
        if (! self::sameCommand($validated, $toExecute)) {
            return GateDecision::refused(GateRefusal::CommandMismatch);
        }

        // 3. authorization lifetime; only the formats this application can verify for an ALLOW:
        //    v1 (no key or 1) and v2. v3 (approval) and anything else is refused here.
        if ($refusal = $this->lifetimeRefusal($auth, [null, 1, 2])) {
            return GateDecision::refused($refusal);
        }

        // 4. signature over the command that will actually run
        $signature = $this->verifier->verify($toExecute, $result);
        if ($signature === SignatureCheck::Unavailable) {
            return GateDecision::refused(GateRefusal::SignatureUnavailable);
        }
        if ($signature !== SignatureCheck::Valid) {
            return GateDecision::refused(GateRefusal::SignatureInvalid);
        }

        // 5. one-time use
        if (! $this->consume($toExecute->requestId, $auth)) {
            return GateDecision::refused(GateRefusal::Replayed);
        }

        return GateDecision::authorized(self::command($toExecute, $result->policyVersion, $auth->expiresAt));
    }

    /** The only place an AuthorizedCommand is built (ArchTest), for both the ALLOW and the approval path. */
    private static function command(ValidationRequest $toExecute, string $policyVersion, int $expiresAt): AuthorizedCommand
    {
        return new AuthorizedCommand(
            $toExecute->requestId, $toExecute->tool, $toExecute->action, $toExecute->target, $toExecute->parameters,
            $policyVersion, $expiresAt,
        );
    }

    /**
     * Gate for a WARNING the user chose to continue and the Scope Enforcer approved. Produces an AuthorizedCommand only if
     * the stored decision is a backend WARNING, the grant is an auth_version 3 / kind "approval" authorization for exactly
     * this request and approver, the command is identical, the lifetime is valid, the signature (over the command, profile
     * and policy hash of the approval) verifies and the request has not been used before.
     */
    public function authorizeApproved(
        ValidationRequest $validated,
        ValidationResult $warning,
        ?ApprovalGrant $grant,
        ValidationRequest $toExecute,
    ): GateDecision {
        try {
            return $this->checkApproved($validated, $warning, $grant, $toExecute);
        } catch (Throwable) {
            return GateDecision::refused(GateRefusal::Unexpected);
        }
    }

    private function checkApproved(ValidationRequest $validated, ValidationResult $warning, ?ApprovalGrant $grant, ValidationRequest $toExecute): GateDecision
    {
        if ($warning->origin !== ValidationResult::ORIGIN_BACKEND) {
            return GateDecision::refused(GateRefusal::NotBackendDecision);
        }
        if ($warning->decision !== Decision::Warning || $warning->executionAllowed !== false) {
            return GateDecision::refused(GateRefusal::NotApprovedWarning);
        }
        if ($grant === null) {
            return GateDecision::refused(GateRefusal::MissingApproval);
        }
        $auth = $grant->authorization;

        // binding to the request, the kind and the fixed approver label
        if ($warning->requestId !== $validated->requestId || $toExecute->requestId !== $validated->requestId) {
            return GateDecision::refused(GateRefusal::RequestIdMismatch);
        }
        if ($auth->authVersion !== 3 || $auth->algorithm !== ScopeEnforcerClient::AUTH_ALGORITHM) {
            return GateDecision::refused($auth->authVersion !== 3 ? GateRefusal::UnsupportedAuthVersion : GateRefusal::UnsupportedAlgorithm);
        }
        if ($auth->kind !== CanonicalString::KIND_APPROVAL
            || $grant->approvalOf !== $validated->requestId || $auth->approvalOf !== $validated->requestId
            || $grant->approvedBy !== (string) $this->config->get('scope_enforcer.requested_by') || $auth->approvedBy !== $grant->approvedBy) {
            return GateDecision::refused(GateRefusal::ApprovalMismatch);
        }
        if (! self::sameCommand($validated, $toExecute)) {
            return GateDecision::refused(GateRefusal::CommandMismatch);
        }

        if ($refusal = $this->lifetimeRefusal($auth, [3])) {
            return GateDecision::refused($refusal);
        }

        if ($this->approvalVerifier === null) {
            return GateDecision::refused(GateRefusal::SignatureUnavailable);
        }
        $signature = $this->approvalVerifier->verifyApproval($toExecute, $grant);
        if ($signature === SignatureCheck::Unavailable) {
            return GateDecision::refused(GateRefusal::SignatureUnavailable);
        }
        if ($signature !== SignatureCheck::Valid) {
            return GateDecision::refused(GateRefusal::SignatureInvalid);
        }

        // one-time use, shared with the ALLOW path (the request_id of a WARNING is never also an ALLOW)
        if (! $this->consume($toExecute->requestId, $auth)) {
            return GateDecision::refused(GateRefusal::Replayed);
        }

        return GateDecision::authorized(self::command($toExecute, $grant->policyVersion, $auth->expiresAt));
    }

    /**
     * Algorithm, accepted formats, TTL, not-yet-valid and expiry of an authorization (the same rules for both kinds).
     *
     * @param  list<int|null>  $versions
     */
    private function lifetimeRefusal(Authorization $auth, array $versions): ?GateRefusal
    {
        if ($auth->algorithm !== ScopeEnforcerClient::AUTH_ALGORITHM) {
            return GateRefusal::UnsupportedAlgorithm;
        }
        if (! in_array($auth->authVersion, $versions, true)) {
            return GateRefusal::UnsupportedAuthVersion;
        }
        if ($auth->expiresAt - $auth->issuedAt > (int) $this->config->get('scope_enforcer.authorization_ttl_max')
            || $auth->expiresAt <= $auth->issuedAt) {
            return GateRefusal::TtlTooLong;
        }
        $now = Carbon::now()->getTimestamp();
        if ($auth->issuedAt > $now + (int) $this->config->get('scope_enforcer.clock_skew')) {
            return GateRefusal::NotYetValid;
        }
        if ($now >= $auth->expiresAt) {
            return GateRefusal::Expired;
        }

        return null;
    }

    /** Consume the request_id atomically, only after every other check passed. The marker outlives the authorization (plus clock skew). */
    private function consume(string $requestId, Authorization $auth): bool
    {
        $ttl = max(1, $auth->expiresAt - Carbon::now()->getTimestamp()) + (int) $this->config->get('scope_enforcer.clock_skew');

        return Cache::add('gate:used:'.$requestId, true, $ttl);
    }

    private static function sameCommand(ValidationRequest $a, ValidationRequest $b): bool
    {
        return $a->tool === $b->tool
            && $a->action === $b->action
            && $a->target === $b->target
            && $a->parameters === $b->parameters;
    }
}
