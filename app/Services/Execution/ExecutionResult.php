<?php

namespace App\Services\Execution;

final class ExecutionResult
{
    /**
     * @param  list<string>  $argv
     */
    public function __construct(
        public readonly string $requestId,
        public readonly ExecutionStatus $status,
        public readonly array $argv,
        public readonly ?int $exitCode = null,
        public readonly string $stdout = '',
        public readonly string $stderr = '',
        public readonly ?int $durationMs = null,
        public readonly ?string $reason = null,
    ) {}

    public static function refused(string $requestId, string $reason, array $argv = []): self
    {
        return new self($requestId, ExecutionStatus::Refused, $argv, reason: $reason);
    }

    /** The kill switch (execution.enabled) is off: nothing was started. */
    public static function disabled(string $requestId, string $reason, array $argv = []): self
    {
        return new self($requestId, ExecutionStatus::Disabled, $argv, reason: $reason);
    }

    /**
     * The binary of a catalogued tool does not exist on this machine. No process was started; the result mirrors a shell's
     * "command not found" (exit code 127) so the user sees what would have happened, with the reason in plain words.
     */
    public static function notInstalled(string $requestId, string $tool, string $reason, array $argv = []): self
    {
        return new self($requestId, ExecutionStatus::NotInstalled, $argv, 127, '', $tool.': command not found', reason: $reason);
    }

    public function wasStarted(): bool
    {
        return ! in_array($this->status, [ExecutionStatus::Refused, ExecutionStatus::Disabled, ExecutionStatus::NotInstalled, ExecutionStatus::Error], true);
    }
}
