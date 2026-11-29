<?php

namespace App\Models;

use App\Enums\PendingStatus;
use App\Services\ScopeEnforcer\ApprovalGrant;
use App\Services\ScopeEnforcer\Authorization;
use App\Services\ScopeEnforcer\Decision;
use App\Services\ScopeEnforcer\FailureCode;
use App\Services\ScopeEnforcer\ValidationRequest;
use App\Services\ScopeEnforcer\ValidationResult;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * A validated command waiting for the user's Execute / Edit / Cancel.
 *
 * The signed authorization is stored here and hidden from every serialization;
 * the browser only ever sees the id. Execution still goes through the
 * ExecutionGate, which re-verifies the HMAC signature over the stored command,
 * so editing a row in the database cannot make a command executable.
 */
class PendingAction extends Model
{
    use HasUlids;

    // identity, ownership, links and state are set explicitly, never mass-assigned
    protected $guarded = ['id', 'user_id', 'activity_log_id', 'parent_id', 'status', 'status_changed_at', 'approval', 'approval_state', 'approved_at'];

    protected $hidden = ['authorization', 'approval'];

    protected function casts(): array
    {
        return [
            'parameters' => 'array',
            'reasons' => 'array',
            'reason_details' => 'array',
            'checks' => 'array',
            'validation' => 'array',
            'authorization' => 'array',
            'approval' => 'array',
            'approvable' => 'boolean',
            'approved_at' => 'datetime',
            'execution_allowed' => 'boolean',
            'expires_at' => 'integer',
            'status_changed_at' => 'datetime',
        ];
    }

    public function activityLog(): BelongsTo
    {
        return $this->belongsTo(ActivityLog::class);
    }

    public function isOwnedBy(?User $user): bool
    {
        return $user !== null && $this->user_id !== null && $this->user_id === $user->id;
    }

    public function isPending(): bool
    {
        return $this->status === PendingStatus::Pending->value;
    }

    /** A backend ALLOW that permits execution. The ExecutionGate still decides at Execute time. */
    public function isAllowCandidate(): bool
    {
        return $this->origin === ValidationResult::ORIGIN_BACKEND
            && $this->decision === Decision::Allow->value
            && $this->execution_allowed === true
            && is_array($this->authorization);
    }

    /**
     * A backend WARNING that the Scope Enforcer reported as approvable and for which no approval was asked for yet.
     * Only an offer: the approval itself can only come from the Scope Enforcer.
     */
    public function isApprovalCandidate(): bool
    {
        return $this->origin === ValidationResult::ORIGIN_BACKEND
            && $this->decision === Decision::Warning->value
            && $this->execution_allowed === false
            && $this->approvable === true
            && $this->approval_state === null;
    }

    /** The signed approval the Scope Enforcer issued for this WARNING, if one is held and well-formed. */
    public function approvalGrant(): ?ApprovalGrant
    {
        return $this->approval_state === 'granted' && $this->decision === Decision::Warning->value && $this->origin === ValidationResult::ORIGIN_BACKEND
            ? ApprovalGrant::fromArray($this->approval)
            : null;
    }

    public function isApproved(): bool
    {
        return $this->approvalGrant() !== null;
    }

    /** Atomically take the right to ask for an approval (a double click or a second tab gets false). */
    public function beginApprovalRequest(): bool
    {
        $changed = static::query()->whereKey($this->getKey())
            ->where('status', PendingStatus::Pending->value)->whereNull('approval_state')->where('decision', Decision::Warning->value)
            ->update(['approval_state' => 'requesting']);

        if ($changed !== 1) {
            return false;
        }
        $this->forceFill(['approval_state' => 'requesting'])->syncOriginal();

        return true;
    }

    /** The Scope Enforcer approved: keep the signed approval (server side only); its lifetime now governs `expires_at`. */
    public function storeApproval(ApprovalGrant $grant): void
    {
        $this->forceFill([
            'approval_state' => 'granted',
            'approval' => $grant->toArray(),
            'approved_at' => now(),
            'expires_at' => $grant->authorization->expiresAt,
        ])->save();
    }

    /** No approval was given: allow another attempt, or (when it can never succeed here) stop offering it. */
    public function endApprovalRequest(bool $stillApprovable): void
    {
        $this->forceFill(['approval_state' => null, 'approvable' => $stillApprovable])->save();
    }

    /** Edit / Cancel: the approval is revoked and never kept. */
    public function discardApproval(): void
    {
        if ($this->approval !== null || $this->approval_state !== null) {
            $this->forceFill(['approval' => null, 'approval_state' => null])->save();
        }
    }

    public function isExpired(): bool
    {
        return $this->expires_at !== null && now()->getTimestamp() >= $this->expires_at;
    }

    /**
     * Atomically leave `pending`. Exactly one of several concurrent callers
     * (double click, two tabs) gets true; everyone else gets false.
     */
    public function claim(PendingStatus $to): bool
    {
        $changed = static::query()->whereKey($this->getKey())->where('status', PendingStatus::Pending->value)
            ->update(['status' => $to->value, 'status_changed_at' => now()]);

        if ($changed !== 1) {
            return false;
        }

        $this->forceFill(['status' => $to->value, 'status_changed_at' => now()])->syncOriginal();

        return true;
    }

    /** Final correction after claim(): the gate refused, so nothing ran. */
    public function markRefused(): void
    {
        $this->forceFill(['status' => PendingStatus::Refused->value, 'status_changed_at' => now()])->save();
    }

    public function toValidationRequest(): ValidationRequest
    {
        return new ValidationRequest($this->request_id, $this->tool, $this->action, $this->target, $this->parameters ?? []);
    }

    /** The stored backend decision, rebuilt for the ExecutionGate. */
    public function toValidationResult(): ValidationResult
    {
        $decision = Decision::tryFrom((string) $this->decision) ?? Decision::Deny;

        if ($this->origin !== ValidationResult::ORIGIN_BACKEND) {
            return ValidationResult::failClosed($this->request_id, FailureCode::tryFrom((string) $this->failure_code) ?? FailureCode::Unexpected);
        }

        $auth = $this->authorization;
        $authorization = is_array($auth) && is_int($auth['issued_at'] ?? null) && is_int($auth['expires_at'] ?? null)
            && is_string($auth['algorithm'] ?? null) && is_string($auth['signature'] ?? null)
            ? new Authorization($auth['issued_at'], $auth['expires_at'], $auth['algorithm'], $auth['signature'], is_int($auth['auth_version'] ?? null) ? $auth['auth_version'] : null)
            : null;

        return ValidationResult::fromBackend(
            $this->request_id, $decision, (string) $this->risk_level, $this->execution_allowed === true,
            $this->reasons ?? [], $this->validation ?? [], (string) $this->policy_version, $authorization,
            $this->reason_details, $this->checks, $this->profile_id, $this->policy_sha256,
        );
    }
}
