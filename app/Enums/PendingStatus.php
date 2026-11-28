<?php

namespace App\Enums;

/**
 * Lifecycle of a pending action. Only `pending` can be acted on; every other
 * state is final.
 */
enum PendingStatus: string
{
    case Pending = 'pending';
    /** Execute was chosen and the authorization was consumed (the run itself is in the history). */
    case Executed = 'executed';
    /** Execute was chosen but the ExecutionGate refused; nothing ran. */
    case Refused = 'refused';
    case Cancelled = 'cancelled';
    /** Replaced by an edit (a new action with a new request_id). */
    case Superseded = 'superseded';
    /** Authorization lifetime ended before Execute; re-validated as a new action. */
    case Expired = 'expired';
}
