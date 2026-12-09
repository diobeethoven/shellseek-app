<?php

namespace App\Services\Execution;

/**
 * Outcome of one attempt to install the package of a missing catalogued tool.
 * `status` is one of: installed, already_installed, disabled, no_package, not_catalogued, sudo_not_ready,
 * timed_out, failed, refused.
 */
final class InstallResult
{
    public function __construct(
        public readonly string $status,
        public readonly string $message,
        public readonly ?string $package = null,
        public readonly ?int $exitCode = null,
        public readonly string $output = '',
        public readonly ?int $durationMs = null,
    ) {}

    public function succeeded(): bool
    {
        return in_array($this->status, ['installed', 'already_installed'], true);
    }
}
