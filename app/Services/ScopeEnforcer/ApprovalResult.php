<?php

namespace App\Services\ScopeEnforcer;

/** Answer to an approval request: either a grant or a refusal (never both). Never throws, never authorizes by itself. */
final class ApprovalResult
{
    /** @param list<array<string, string>>|null $reasonDetails the CURRENT reasons, only for ReasonsChanged (display only) */
    private function __construct(
        public readonly ?ApprovalGrant $grant,
        public readonly ?ApprovalRefusal $refusal,
        public readonly ?array $reasonDetails = null,
    ) {}

    public static function granted(ApprovalGrant $grant): self
    {
        return new self($grant, null);
    }

    public static function refused(ApprovalRefusal $refusal, ?array $reasonDetails = null): self
    {
        return new self(null, $refusal, $reasonDetails);
    }

    public function isGranted(): bool
    {
        return $this->grant !== null;
    }
}
