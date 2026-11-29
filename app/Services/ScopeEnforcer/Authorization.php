<?php

namespace App\Services\ScopeEnforcer;

/**
 * Signed authorization issued by the backend on ALLOW.
 *
 * The client only checks its *shape*. Signature, lifetime and binding to
 * the command are verified by the ExecutionGate.
 */
final class Authorization
{
    public function __construct(
        public readonly int $issuedAt,
        public readonly int $expiresAt,
        public readonly string $algorithm,
        public readonly string $signature,
        /** null = a v1 token (the key is absent); 2 = the signature also binds profile_id and policy_sha256. */
        public readonly ?int $authVersion = null,
        /** Approval authorizations only (auth_version 3): kind "approval", the WARNING request_id and the approver label. */
        public readonly ?string $kind = null,
        public readonly ?string $approvalOf = null,
        public readonly ?string $approvedBy = null,
    ) {}

    public function toArray(): array
    {
        return [
            'issued_at' => $this->issuedAt,
            'expires_at' => $this->expiresAt,
            'algorithm' => $this->algorithm,
            'signature' => $this->signature,
        ] + ($this->authVersion === null ? [] : ['auth_version' => $this->authVersion])
          + ($this->kind === null ? [] : ['kind' => $this->kind, 'approval_of' => $this->approvalOf, 'approved_by' => $this->approvedBy]);
    }
}
