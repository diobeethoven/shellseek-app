<?php

namespace App\Services\Execution;

enum ExecutionStatus: string
{
    case Completed = 'completed';
    case TimedOut = 'timed_out';
    case OutputLimitExceeded = 'output_limit_exceeded';
    case Refused = 'refused';
    case Disabled = 'disabled';
    /** The authorized command was run by choice, but its binary is not installed here (exit 127 equivalent, no process started). */
    case NotInstalled = 'not_installed';
    case Error = 'error';
}
