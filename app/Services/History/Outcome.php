<?php

namespace App\Services\History;

/**
 * Summary of how far a request got and how it ended.
 */
enum Outcome: string
{
    case InProgress = 'in_progress';
    case LlmFailed = 'llm_failed';
    case ParseFailed = 'parse_failed';
    case FailClosed = 'fail_closed';
    case Denied = 'denied';
    case Warning = 'warning';
    case Allowed = 'allowed';
    case GateRefused = 'gate_refused';
    case Authorized = 'authorized';
    case Executed = 'executed';
    case TimedOut = 'timed_out';
    case OutputLimitExceeded = 'output_limit_exceeded';
    case ExecutionRefused = 'execution_refused';
    case ExecutionDisabled = 'execution_disabled';
    case ToolNotInstalled = 'tool_not_installed';
    case ExecutionError = 'execution_error';
    case AwaitingConfirmation = 'awaiting_confirmation';
    case Cancelled = 'cancelled';
    case Superseded = 'superseded';
    case Expired = 'expired';

    public function label(): string
    {
        return match ($this) {
            self::InProgress => 'In progress',
            self::LlmFailed => 'LLM failed',
            self::ParseFailed => 'Invalid LLM output',
            self::FailClosed => 'Fail-closed (DENY)',
            self::Denied => 'Denied',
            self::Warning => 'Warning – held',
            self::Allowed => 'Allowed',
            self::GateRefused => 'Gate refused',
            self::Authorized => 'Authorized',
            self::Executed => 'Executed',
            self::TimedOut => 'Timed out',
            self::OutputLimitExceeded => 'Output limit',
            self::ExecutionRefused => 'Execution refused',
            self::ExecutionDisabled => 'Execution disabled',
            self::ToolNotInstalled => 'Tool not installed',
            self::ExecutionError => 'Execution error',
            self::AwaitingConfirmation => 'Awaiting confirmation',
            self::Cancelled => 'Cancelled',
            self::Superseded => 'Superseded by an edit',
            self::Expired => 'Authorization expired',
        };
    }

    /** Visual tone for the UI: ok | warn | deny | neutral. */
    public function tone(): string
    {
        return match ($this) {
            self::Executed, self::Allowed, self::Authorized, self::AwaitingConfirmation => 'ok',
            self::Warning, self::TimedOut, self::OutputLimitExceeded, self::ExecutionDisabled, self::ToolNotInstalled => 'warn',
            self::FailClosed, self::Denied, self::GateRefused, self::ExecutionRefused, self::ExecutionError => 'deny',
            self::InProgress, self::LlmFailed, self::ParseFailed, self::Cancelled, self::Superseded, self::Expired => 'neutral',
        };
    }

    /**
     * True once the pipeline can no longer write to the row. InProgress,
     * Allowed (gate pending), Authorized (execution pending) and
     * AwaitingConfirmation (user has not chosen yet) are still
     * running, so such rows cannot be archived or deleted.
     */
    public function isFinal(): bool
    {
        return ! in_array($this, [self::InProgress, self::Allowed, self::Authorized, self::AwaitingConfirmation], true);
    }
}
