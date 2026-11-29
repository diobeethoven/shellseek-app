<?php

namespace App\Services\ScopeEnforcer;

/**
 * A signed approval of a WARNING issued by the Scope Enforcer (auth_version 3, kind "approval").
 * Like Authorization the client only checks its shape; the ExecutionGate verifies signature, lifetime and
 * binding to the command. The profile and policy hash are those the approval was issued under (they can differ
 * from the WARNING's when the active policy changed in between).
 */
final class ApprovalGrant
{
    public function __construct(
        public readonly Authorization $authorization,
        public readonly string $approvalOf,
        public readonly string $approvedBy,
        public readonly string $policyVersion,
        public readonly string $profileId,
        public readonly string $policySha256,
        public readonly bool $policyChanged,
    ) {}

    /** What is stored with the pending action (server side only, never shown or sent to the browser). */
    public function toArray(): array
    {
        return [
            'authorization' => $this->authorization->toArray(),
            'approval_of' => $this->approvalOf,
            'approved_by' => $this->approvedBy,
            'policy_version' => $this->policyVersion,
            'profile_id' => $this->profileId,
            'policy_sha256' => $this->policySha256,
            'policy_changed' => $this->policyChanged,
        ];
    }

    /** Rebuild from the stored array; null when it is not exactly a well-formed approval (never "repaired"). */
    public static function fromArray(mixed $data): ?self
    {
        if (! is_array($data) || ! is_array($data['authorization'] ?? null)) {
            return null;
        }
        $a = $data['authorization'];
        foreach (['issued_at', 'expires_at', 'auth_version'] as $key) {
            if (! is_int($a[$key] ?? null)) {
                return null;
            }
        }
        foreach (['algorithm', 'signature', 'kind', 'approval_of', 'approved_by'] as $key) {
            if (! is_string($a[$key] ?? null)) {
                return null;
            }
        }
        foreach (['approval_of', 'approved_by', 'policy_version', 'profile_id', 'policy_sha256'] as $key) {
            if (! is_string($data[$key] ?? null)) {
                return null;
            }
        }

        return new self(
            new Authorization($a['issued_at'], $a['expires_at'], $a['algorithm'], $a['signature'], $a['auth_version'], $a['kind'], $a['approval_of'], $a['approved_by']),
            $data['approval_of'], $data['approved_by'], $data['policy_version'], $data['profile_id'], $data['policy_sha256'],
            ($data['policy_changed'] ?? false) === true,
        );
    }
}
