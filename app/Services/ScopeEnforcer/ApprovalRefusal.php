<?php

namespace App\Services\ScopeEnforcer;

/**
 * Why a request for human approval of a WARNING did not give an approval. The cases mirror the
 * error codes of VM 2's POST /api/v1/approve (docs/approval-api.md) plus the local fail-closed ones.
 * Nothing here ever authorizes anything.
 */
enum ApprovalRefusal: string
{
    /** No trustworthy answer (token, network, timeout, 5xx, bad JSON, bad signature shape): the WARNING stays held. */
    case Unavailable = 'approval_unavailable';
    case InvalidRequest = 'invalid_request';
    case NotFound = 'not_found';
    case AlreadyApproved = 'already_approved';
    case Expired = 'expired';
    case ApproverMismatch = 'approver_mismatch';
    case NowDenied = 'now_denied';
    case CommandMismatch = 'command_mismatch';
    case NotWarning = 'not_warning';
    case NotApprovable = 'not_approvable';
    case ReasonsChanged = 'reasons_changed';

    public function message(): string
    {
        return match ($this) {
            self::Unavailable => 'The Scope Enforcer could not give an approval (unreachable, rejected the request or sent an unusable answer). The command is still held and was not executed.',
            self::InvalidRequest => 'The Scope Enforcer rejected the approval request as malformed. The command is still held and was not executed.',
            self::NotFound => 'The Scope Enforcer has no open WARNING for this request (approval may be switched off there). Edit the command to validate it again.',
            self::AlreadyApproved => 'The Scope Enforcer says this WARNING was already approved, but no approval is held here. Edit the command to validate it again.',
            self::Expired => 'The approval window for this WARNING is over.',
            self::ApproverMismatch => 'The Scope Enforcer refused: the approver does not match the requester of this WARNING.',
            self::NowDenied => 'The Scope Enforcer now DENIES this command under the active policy, so it cannot be approved.',
            self::CommandMismatch => 'The Scope Enforcer refused: the command differs from the one that was given the WARNING.',
            self::NotWarning => 'The Scope Enforcer no longer rates this command as WARNING, so it cannot be approved. Edit the command to validate it again.',
            self::NotApprovable => 'The Scope Enforcer does not allow a human to approve this WARNING.',
            self::ReasonsChanged => 'The reasons for this WARNING changed since you saw them. Review the new reasons below and choose again.',
        };
    }

    /** Refusals after which approving this same pending action can never succeed (it can only be edited or cancelled). */
    public function isFinalForThisAction(): bool
    {
        return in_array($this, [
            self::NotFound, self::AlreadyApproved, self::ApproverMismatch, self::NowDenied,
            self::CommandMismatch, self::NotWarning, self::NotApprovable,
        ], true);
    }

    public function httpStatus(): int
    {
        return match ($this) {
            self::Unavailable => 503,
            self::InvalidRequest => 502,
            self::NowDenied, self::NotApprovable => 403,
            self::NotFound => 404,
            self::Expired => 410,
            default => 409,
        };
    }
}
