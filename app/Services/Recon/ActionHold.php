<?php

namespace App\Services\Recon;

use App\Enums\PendingStatus;
use App\Models\ActivityLog;
use App\Models\PendingAction;
use App\Services\History\HistoryLogService;
use App\Services\History\HistoryWriteException;
use App\Services\ScopeEnforcer\Decision;
use App\Services\ScopeEnforcer\ScopeEnforcerClient;
use App\Services\ScopeEnforcer\ValidationRequest;
use Throwable;

/**
 * Sends a command to the Scope Enforcer and stores the answer as a pending
 * action. It NEVER executes anything: it neither calls the ExecutionGate nor
 * the ExecutionService. Used for the first validation, for an edit and for
 * the re-validation after an authorization expired.
 *
 * Every outcome (ALLOW, WARNING, DENY, fail-closed) is stored, so the user can
 * see the reasons and choose Edit or Cancel (and Execute only for ALLOW).
 */
class ActionHold
{
    public function __construct(
        private readonly ScopeEnforcerClient $enforcer,
        private readonly HistoryLogService $history,
    ) {}

    /**
     * @throws HistoryWriteException when the history or the pending row cannot be written
     */
    public function validateAndHold(ActivityLog $log, ValidationRequest $request, ?int $userId, ?PendingAction $parent = null): PendingAction
    {
        $validation = $this->enforcer->validate($request);
        $this->history->recordValidation($log, $validation);

        if ($validation->isAllowCandidate()) {
            $this->history->recordAwaitingConfirmation($log);
        }

        try {
            $pending = (new PendingAction)->forceFill([
                'user_id' => $userId,
                'activity_log_id' => $log->id,
                'parent_id' => $parent?->id,
                'status' => PendingStatus::Pending->value,
            ]);
            $pending->fill([
                'request_id' => $request->requestId,
                'tool' => $request->tool,
                'action' => $request->action,
                'target' => $request->target,
                'parameters' => $request->parameters,
                'decision' => $validation->decision->value,
                'risk_level' => $validation->riskLevel,
                'execution_allowed' => $validation->executionAllowed,
                'approvable' => $validation->approvable,
                'policy_version' => $validation->policyVersion,
                'profile_id' => $validation->profileId,
                'policy_sha256' => $validation->policySha256,
                'origin' => $validation->origin,
                'failure_code' => $validation->failureCode?->value,
                'reasons' => $validation->reasons,
                'reason_details' => $validation->reasonDetails,
                'checks' => $validation->checks,
                'validation' => $validation->validation,
                'authorization' => $validation->decision === Decision::Allow ? $validation->authorization?->toArray() : null,
                'expires_at' => $validation->decision === Decision::Allow ? $validation->authorization?->expiresAt : null,
            ])->save();
        } catch (Throwable $e) {
            throw new HistoryWriteException('Pending action could not be stored ('.$e::class.').', 0, $e);
        }

        return $pending;
    }
}
