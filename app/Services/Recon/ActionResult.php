<?php

namespace App\Services\Recon;

use App\Models\ActivityLog;
use App\Models\PendingAction;

/**
 * Result of Execute / Edit / Cancel. `pending` is the action the user should
 * look at next (the same one, or a new one after an edit or a re-validation).
 */
final class ActionResult
{
    public function __construct(
        public readonly int $http,
        public readonly string $status,
        public readonly string $message,
        public readonly string $tone,
        public readonly ?PendingAction $pending = null,
        public readonly ?ActivityLog $log = null,
        public readonly ?PendingAction $previous = null,
    ) {}

    public static function error(int $http, string $status, string $message, ?PendingAction $pending = null): self
    {
        return new self($http, $status, $message, 'deny', $pending, $pending?->activityLog);
    }
}
