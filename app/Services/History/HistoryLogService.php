<?php

namespace App\Services\History;

use App\Models\ActivityLog;
use App\Services\Command\ParseResult;
use App\Services\Execution\ExecutionResult;
use App\Services\Execution\ExecutionStatus;
use App\Services\Execution\GateDecision;
use App\Services\Llm\LlmResult;
use App\Services\ScopeEnforcer\ApprovalGrant;
use App\Services\ScopeEnforcer\Decision;
use App\Services\ScopeEnforcer\ValidationRequest;
use App\Services\ScopeEnforcer\ValidationResult;
use Throwable;

/**
 * Records every request in activity_logs (one row, updated per stage).
 *
 * Every text/array value passes through SecretMasker before it is written.
 * Any write failure raises HistoryWriteException; the caller must then stop
 * and must not execute anything.
 */
class HistoryLogService
{
    public const MAX_TEXT_BYTES = 4096;

    public const MAX_OUTPUT_BYTES = 65536;

    public function __construct(private readonly SecretMasker $masker) {}

    /**
     * @param  int|null  $userId  local account that made the request (stored
     *                            here only; never sent to the Scope Enforcer)
     */
    public function start(string $instruction, ?int $userId = null): ActivityLog
    {
        return $this->write((new ActivityLog)->forceFill(['user_id' => $userId]), [
            'instruction' => $this->text($instruction, self::MAX_TEXT_BYTES),
            'stage' => 'llm',
            'outcome' => Outcome::InProgress->value,
        ]);
    }

    /**
     * A new row for a follow-up of an earlier row: an edit or a re-validation
     * after the authorization expired. It has its own request_id and its own
     * Scope Enforcer decision; the instruction is copied for context.
     */
    public function startFollowUp(ActivityLog $parent, string $stage, string $confirmation, ?int $userId): ActivityLog
    {
        return $this->write((new ActivityLog)->forceFill(['user_id' => $userId]), [
            'instruction' => $this->text($parent->instruction, self::MAX_TEXT_BYTES),
            'stage' => $stage,
            'outcome' => Outcome::InProgress->value,
            'confirmation' => $confirmation,
            'confirmed_at' => now(),
            'llm_model' => $parent->llm_model,
        ]);
    }

    /** The command of a follow-up row (no LLM or parser involved). */
    public function recordCommand(ActivityLog $log, ValidationRequest $request, string $originalTarget): ActivityLog
    {
        return $this->write($log, [
            'request_id' => $request->requestId,
            'tool' => $this->text($request->tool, self::MAX_TEXT_BYTES),
            'action' => $this->text($request->action, self::MAX_TEXT_BYTES),
            'target' => $this->text($request->target, self::MAX_TEXT_BYTES),
            'target_original' => $this->text($originalTarget, self::MAX_TEXT_BYTES),
            'parameters' => $this->masker->maskArray($request->parameters),
        ]);
    }

    /** An ALLOW is stored as a pending action; nothing runs until the user confirms. */
    public function recordAwaitingConfirmation(ActivityLog $log): ActivityLog
    {
        return $this->write($log, [
            'stage' => 'confirm',
            'outcome' => Outcome::AwaitingConfirmation->value,
        ]);
    }

    /**
     * The user's choice (confirmed | cancelled | superseded | expired). The
     * outcome is only changed when one is given.
     */
    public function recordConfirmation(ActivityLog $log, string $confirmation, ?Outcome $outcome = null): ActivityLog
    {
        $attributes = ['confirmation' => $confirmation, 'confirmed_at' => now()];
        if ($outcome !== null) {
            $attributes['stage'] = 'confirm';
            $attributes['outcome'] = $outcome->value;
        }

        return $this->write($log, $attributes);
    }

    /**
     * One step of the human-approval flow for a WARNING: `requested` (before VM 2 is asked), `granted`, or the
     * refusal code (`reasons_changed`, `now_denied`, `approval_unavailable`, ...). Audit only: who approved is the
     * fixed label sent to VM 2 plus the row's local owner; the signature is never stored here.
     * A grant makes the row wait for Execute / Edit / Cancel again.
     */
    public function recordApproval(ActivityLog $log, string $status, ?ApprovalGrant $grant = null): ActivityLog
    {
        $attributes = ['stage' => 'approve', 'approval_status' => $this->text($status, 24)];
        if ($grant !== null) {
            $attributes += [
                'outcome' => Outcome::AwaitingConfirmation->value,
                'approved_by' => $this->text($grant->approvedBy, 64),
                'approved_at' => now(),
                'approval_profile_id' => $this->text($grant->profileId, 64),
                'approval_policy_sha256' => $this->text($grant->policySha256, 64),
                'approval_policy_changed' => $grant->policyChanged,
                'authorization_issued_at' => $grant->authorization->issuedAt,
                'authorization_expires_at' => $grant->authorization->expiresAt,
            ];
        }

        return $this->write($log, $attributes);
    }

    public function recordLlm(ActivityLog $log, LlmResult $result): ActivityLog
    {
        return $this->write($log, [
            'stage' => 'llm',
            'outcome' => ($result->isSuccess() ? Outcome::InProgress : Outcome::LlmFailed)->value,
            'llm_model' => $result->model,
            'llm_output' => $this->text($result->content, self::MAX_TEXT_BYTES),
            'llm_failure' => $result->failure?->value,
            'llm_duration_ms' => $result->durationMs,
        ]);
    }

    public function recordParse(ActivityLog $log, ParseResult $result): ActivityLog
    {
        $request = $result->request;

        return $this->write($log, [
            'stage' => 'parse',
            'outcome' => ($result->isSuccess() ? Outcome::InProgress : Outcome::ParseFailed)->value,
            'request_id' => $result->requestId,
            'parse_failure' => $result->failure?->value,
            'parse_detail' => $this->text($result->message(), self::MAX_TEXT_BYTES),
            'tool' => $this->text($request?->tool, self::MAX_TEXT_BYTES),
            'action' => $this->text($request?->action, self::MAX_TEXT_BYTES),
            'target' => $this->text($request?->target, self::MAX_TEXT_BYTES),
            'parameters' => $this->masker->maskArray($request?->parameters),
        ]);
    }

    /**
     * Target as the LLM wrote it and the canonical form that is sent to the
     * Scope Enforcer, signed by it and executed (TargetCanonicalizer).
     */
    public function recordTarget(ActivityLog $log, string $original, string $canonical): ActivityLog
    {
        return $this->write($log, [
            'target_original' => $this->text($original, self::MAX_TEXT_BYTES),
            'target' => $this->text($canonical, self::MAX_TEXT_BYTES),
        ]);
    }

    public function recordValidation(ActivityLog $log, ValidationResult $result): ActivityLog
    {
        $outcome = match (true) {
            $result->isFailClosed() => Outcome::FailClosed,
            $result->decision === Decision::Allow => Outcome::Allowed,
            $result->decision === Decision::Warning => Outcome::Warning,
            default => Outcome::Denied,
        };

        return $this->write($log, [
            'stage' => 'validate',
            'outcome' => $outcome->value,
            'decision' => $result->decision->value,
            'risk_level' => $result->riskLevel,
            'execution_allowed' => $result->executionAllowed,
            'reasons' => $this->masker->maskArray($result->reasons),
            'validation' => $result->validation,
            'policy_version' => $this->text($result->policyVersion, 64),
            'profile_id' => $this->text($result->profileId, 64),
            'policy_sha256' => $this->text($result->policySha256, 64),
            'origin' => $result->origin,
            'failure_code' => $result->failureCode?->value,
            'approvable' => $result->approvable,
            'authorization_issued_at' => $result->authorization?->issuedAt,
            'authorization_expires_at' => $result->authorization?->expiresAt,
        ]);
    }

    /**
     * The authorization expired before execution and the identical command
     * was validated again under a new request_id.
     */
    public function recordRevalidation(ActivityLog $log, string $newRequestId): ActivityLog
    {
        return $this->write($log, [
            'original_request_id' => $log->original_request_id ?? $log->request_id,
            'request_id' => $newRequestId,
            'revalidated' => true,
        ]);
    }

    public function recordGate(ActivityLog $log, GateDecision $decision): ActivityLog
    {
        return $this->write($log, [
            'stage' => 'gate',
            'outcome' => ($decision->isAuthorized() ? Outcome::Authorized : Outcome::GateRefused)->value,
            'gate_refusal' => $decision->refusal?->value,
        ]);
    }

    /** Audit only: that and how an install of the missing tool was attempted (never changes a decision or outcome). */
    public function recordToolInstall(ActivityLog $log, string $status): ActivityLog
    {
        return $this->write($log, [
            'tool_install_status' => $this->text($status, 32),
            'tool_install_at' => now(),
        ]);
    }

    public function recordExecution(ActivityLog $log, ExecutionResult $result, ?string $toolVersion = null): ActivityLog
    {
        $outcome = match ($result->status) {
            ExecutionStatus::Completed => Outcome::Executed,
            ExecutionStatus::TimedOut => Outcome::TimedOut,
            ExecutionStatus::OutputLimitExceeded => Outcome::OutputLimitExceeded,
            ExecutionStatus::Refused => Outcome::ExecutionRefused,
            ExecutionStatus::Disabled => Outcome::ExecutionDisabled,
            ExecutionStatus::NotInstalled => Outcome::ToolNotInstalled,
            ExecutionStatus::Error => Outcome::ExecutionError,
        };

        return $this->write($log, [
            'stage' => 'execute',
            'outcome' => $outcome->value,
            'execution_status' => $result->status->value,
            'exit_code' => $result->exitCode,
            'argv' => $this->masker->maskArray($result->argv),
            'stdout' => $this->text($result->stdout, self::MAX_OUTPUT_BYTES),
            'stderr' => $this->text($result->stderr, self::MAX_OUTPUT_BYTES),
            'execution_duration_ms' => $result->durationMs,
            'execution_reason' => $this->text($result->reason, self::MAX_TEXT_BYTES),
            'tool_version' => $this->text($toolVersion, 128),
        ]);
    }

    private function write(ActivityLog $log, array $attributes): ActivityLog
    {
        try {
            $log->fill($attributes)->save();
        } catch (Throwable $e) {
            throw new HistoryWriteException('Activity history could not be written ('.$e::class.').', 0, $e);
        }

        // An UPDATE on a row deleted in the meantime affects 0 rows without an
        // error. Treat a vanished row as a write failure so the caller never
        // continues (and never executes) without a history record.
        try {
            $stillThere = $log->newQuery()->whereKey($log->getKey())->exists();
        } catch (Throwable $e) {
            throw new HistoryWriteException('Activity history could not be written ('.$e::class.').', 0, $e);
        }
        if (! $stillThere) {
            throw new HistoryWriteException('Activity history row no longer exists.');
        }

        return $log;
    }

    /**
     * Mask secrets first (on the full text), then cut to a valid-UTF-8 prefix.
     */
    private function text(?string $value, int $maxBytes): ?string
    {
        if ($value === null) {
            return null;
        }

        $masked = (string) $this->masker->mask($value);
        if (strlen($masked) <= $maxBytes) {
            return mb_scrub($masked, 'UTF-8');
        }

        return mb_scrub(substr($masked, 0, $maxBytes), 'UTF-8').'…[truncated]';
    }
}
