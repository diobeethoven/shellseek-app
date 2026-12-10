<?php

namespace App\Services\Recon;

use App\Enums\PendingStatus;
use App\Models\ActivityLog;
use App\Models\PendingAction;
use App\Services\Command\RequestIdGenerator;
use App\Services\Command\TargetCanonicalizer;
use App\Services\Execution\ExecutionGate;
use App\Services\Execution\ExecutionService;
use App\Services\Execution\ExecutionStatus;
use App\Services\Execution\ToolAvailability;
use App\Services\Execution\ToolInstaller;
use App\Services\Execution\ToolVersionProbe;
use App\Services\History\HistoryLogService;
use App\Services\History\HistoryWriteException;
use App\Services\History\Outcome;
use App\Services\ScopeEnforcer\ApprovalRefusal;
use App\Services\ScopeEnforcer\ScopeEnforcerApprovalClient;
use App\Services\ScopeEnforcer\Decision;
use App\Services\ScopeEnforcer\ValidationRequest;
use App\Services\ScopeEnforcer\ValidationResult;
use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * The user's choice on a pending action: Approve (WARNING only, feature switch), Execute, Edit or Cancel.
 *
 * Laravel decides nothing about scope here. Execute needs a stored backend
 * ALLOW and still goes through the ExecutionGate (signature, expiry, binding,
 * single use) and the ExecutionService (kill switch). An action is claimed
 * atomically (pending -> other state) BEFORE anything else happens, so a
 * double click or a second tab can never run it twice.
 *
 * Approve asks the Scope Enforcer to approve a WARNING the user chose to continue; only VM 2 can issue the signed
 * approval (auth_version 3) and the ExecutionGate verifies it like an ALLOW. DENY can never be approved.
 *
 * Ownership is checked by the controller.
 */
class ConfirmationService
{
    public function __construct(
        private readonly HistoryLogService $history,
        private readonly ActionHold $hold,
        private readonly ExecutionGate $gate,
        private readonly ExecutionService $executor,
        private readonly RequestIdGenerator $ids,
        private readonly TargetCanonicalizer $targets,
        private readonly ToolAvailability $availability,
        private readonly ToolVersionProbe $versions,
        private readonly WarningApprovalPolicy $approvalPolicy,
        private readonly ScopeEnforcerApprovalClient $approvals,
        private readonly ToolInstaller $installer,
    ) {}

    public function execute(PendingAction $pending): ActionResult
    {
        try {
            if (! $pending->isPending()) {
                return ActionResult::error(409, 'not_pending', 'This action was already handled ('.$pending->status.'). Nothing was executed.', $pending);
            }
            // an ALLOW, or (switch on) a WARNING the Scope Enforcer approved after the user chose to continue
            $approved = ! $pending->isAllowCandidate() && $this->approvalPolicy->isEnabled() && $pending->isApproved();
            if (! $pending->isAllowCandidate() && ! $approved) {
                return ActionResult::error(403, 'execution_not_permitted', $this->approvalPolicy->isEnabled()
                    ? 'Only an ALLOW decision, or a WARNING approved by the Scope Enforcer, can be executed. This action was not executed.'
                    : 'Only an ALLOW decision can be executed. This action was not executed.', $pending);
            }
            $log = $pending->activityLog;
            if ($log === null) {
                return ActionResult::error(409, 'history_missing', 'The history record of this action no longer exists. For safety nothing was executed.', $pending);
            }

            // A missing binary no longer blocks Execute: the user may run it anyway and then sees "command not found"
            // with the reason (ExecutionService). The decision above (ALLOW / approved WARNING) and the gate below
            // are unchanged, so the Scope Enforcer still limits what can ever be run.

            // An authorization lives 60 s: after that it is never executed, the
            // command is validated again and the user must confirm again.
            if ($pending->isExpired()) {
                return $this->reauthorize($pending, $log, $approved ? 'approval' : 'authorization');
            }

            if (! $pending->claim(PendingStatus::Executed)) {
                return ActionResult::error(409, 'not_pending', 'This action was already handled. Nothing was executed.', $pending->refresh());
            }

            $this->history->recordConfirmation($log, 'confirmed');

            $request = $pending->toValidationRequest();
            $gate = $approved
                ? $this->gate->authorizeApproved($request, $pending->toValidationResult(), $pending->approvalGrant(), $request)
                : $this->gate->authorize($request, $pending->toValidationResult(), $request);
            $this->history->recordGate($log, $gate);
            if (! $gate->isAuthorized()) {
                $pending->markRefused();

                return new ActionResult(409, 'gate_refused', $gate->refusal->message(), 'deny', $pending, $log->refresh());
            }

            $execution = $this->executor->run($gate->command);
            // Audit only: the tool version never changes the result. Probed after the run,
            // and only if a process was actually started (kill switch on).
            $this->history->recordExecution($log, $execution, $execution->wasStarted() ? $this->versions->probe($pending->tool) : null);

            $completed = $execution->status === ExecutionStatus::Completed;
            $message = match ($execution->status) {
                ExecutionStatus::Completed => 'Command executed.',
                ExecutionStatus::TimedOut => 'Command stopped: timeout reached.',
                ExecutionStatus::OutputLimitExceeded => 'Command stopped: output limit reached.',
                ExecutionStatus::Disabled => 'Execution is disabled: the command was authorized but not run.',
                ExecutionStatus::NotInstalled => 'Command not found: the tool is not installed on this machine, so nothing ran. '.(string) $execution->reason,
                default => (string) ($execution->reason ?? 'Command was not executed.'),
            };

            return new ActionResult(
                200, $completed ? ReconStatus::Executed->value : ReconStatus::ExecutionNotCompleted->value,
                $message, $completed ? 'ok' : 'warn', $pending, $log->refresh(),
            );
        } catch (Throwable $e) {
            return $this->failure($e, $pending);
        }
    }

    /**
     * "Install" (optionally "and run") for a MISSING catalogued tool of a command the Scope Enforcer already let through.
     * Only an ALLOW, or a WARNING the Scope Enforcer approved, can reach this; DENY and fail-closed results never can.
     * The package comes from the catalog, the user must be the owner, and the install changes no decision. With $thenRun
     * the normal Execute path follows (gate, expiry check and, if the 60 s authorization ran out meanwhile, a new validation).
     */
    public function install(PendingAction $pending, bool $thenRun): ActionResult
    {
        try {
            if (! $pending->isPending()) {
                return ActionResult::error(409, 'not_pending', 'This action was already handled ('.$pending->status.'). Nothing was installed or executed.', $pending);
            }
            $approved = ! $pending->isAllowCandidate() && $this->approvalPolicy->isEnabled() && $pending->isApproved();
            if (! $pending->isAllowCandidate() && ! $approved) {
                return ActionResult::error(403, 'install_not_permitted', 'Installing a tool is only offered for a command the Scope Enforcer allowed (ALLOW, or an approved WARNING). Nothing was installed.', $pending);
            }
            $log = $pending->activityLog;
            if ($log === null) {
                return ActionResult::error(409, 'history_missing', 'The history record of this action no longer exists. For safety nothing was installed.', $pending);
            }
            if (! $this->availability->isMissing($pending->tool)) {
                return $thenRun ? $this->execute($pending) : ActionResult::error(409, 'already_installed', 'The tool "'.$pending->tool.'" is already installed.', $pending);
            }

            $result = $this->installer->install($pending->tool);
            $this->history->recordToolInstall($log, $result->status);

            if (! $result->succeeded()) {
                return new ActionResult(409, 'tool_install_'.$result->status, $result->message.' Nothing was executed.', 'warn', $pending, $log->refresh());
            }
            if ($thenRun) {
                return $this->execute($pending->refresh());
            }

            return new ActionResult(200, 'tool_installed', $result->message.' Nothing has been executed yet; choose Execute, Edit or Cancel.', 'ok', $pending, $log->refresh());
        } catch (Throwable $e) {
            return $this->failure($e, $pending);
        }
    }

    /**
     * "Continue" on a WARNING: ask the Scope Enforcer for a human approval. The user is the owner of the action (checked by
     * the controller); VM 2 evaluates the same command again under the policy active now and only then issues a signed,
     * short-lived, single-use approval. Any failure leaves the WARNING held with no authorization (fail-closed).
     * Nothing is executed here: after a grant the user still chooses Execute, Edit or Cancel.
     */
    public function approve(PendingAction $pending): ActionResult
    {
        try {
            if (! $this->approvalPolicy->isEnabled()) {
                return ActionResult::error(403, 'approval_disabled', 'Human approval of WARNING decisions is switched off. Nothing was executed.', $pending);
            }
            if (! $pending->isPending()) {
                return ActionResult::error(409, 'not_pending', 'This action was already handled ('.$pending->status.'). Nothing was executed.', $pending);
            }
            // DENY, ALLOW and fail-closed results never reach the Scope Enforcer's approval route from here
            if ($pending->origin !== ValidationResult::ORIGIN_BACKEND || $pending->decision !== Decision::Warning->value) {
                return ActionResult::error(403, 'approval_not_permitted', 'Only a WARNING decision can be approved. Nothing was executed.', $pending);
            }
            if ($pending->approval_state !== null) {
                return ActionResult::error(409, 'already_approved', 'An approval was already requested for this action. Nothing was executed.', $pending);
            }
            if ($pending->approvable !== true) {
                return ActionResult::error(403, 'not_approvable', ApprovalRefusal::NotApprovable->message().' Nothing was executed.', $pending);
            }
            $log = $pending->activityLog;
            if ($log === null) {
                return ActionResult::error(409, 'history_missing', 'The history record of this action no longer exists. For safety nothing was done.', $pending);
            }
            if (! $pending->beginApprovalRequest()) {
                return ActionResult::error(409, 'approval_in_progress', 'An approval for this action is already being requested.', $pending->refresh());
            }

            try {
                $this->history->recordApproval($log, 'requested');
            } catch (HistoryWriteException $e) {
                $pending->endApprovalRequest(true);
                throw $e;
            }

            $codes = [];
            foreach ($pending->reason_details ?? [] as $detail) {
                if (is_string($detail['code'] ?? null)) {
                    $codes[] = $detail['code'];
                }
            }
            $result = $this->approvals->approve($pending->toValidationRequest(), $codes);

            if ($result->isGranted()) {
                $pending->storeApproval($result->grant);
                $this->history->recordApproval($log, 'granted', $result->grant);

                return new ActionResult(
                    200, 'approved',
                    'Approved by the Scope Enforcer'.($result->grant->policyChanged ? ' (the active policy changed since the WARNING; it was evaluated with the one active now)' : '')
                    .'. Nothing has been executed yet; choose Execute, Edit or Cancel.',
                    'ok', $pending, $log->refresh(),
                );
            }

            $refusal = $result->refusal;
            $this->history->recordApproval($log, $refusal->value);

            if ($refusal === ApprovalRefusal::Expired) {
                $pending->endApprovalRequest(false);

                return $this->reauthorize($pending, $log, 'approval window');
            }
            if ($refusal === ApprovalRefusal::ReasonsChanged && $result->reasonDetails !== null) {
                $pending->forceFill(['reason_details' => $result->reasonDetails]);
            }
            $pending->endApprovalRequest(! $refusal->isFinalForThisAction());

            return new ActionResult($refusal->httpStatus(), $refusal->value, $refusal->message(), $refusal === ApprovalRefusal::ReasonsChanged ? 'warn' : 'deny', $pending, $log->refresh());
        } catch (Throwable $e) {
            return $this->failure($e, $pending);
        }
    }

    /**
     * Change target and/or parameters. tool and action cannot be edited (that
     * would be a new request). The result is ALWAYS validated again, under a
     * new request_id, so an old signature can never cover the new command.
     *
     * @param  list<string>  $parameters
     */
    public function edit(PendingAction $pending, string $target, array $parameters): ActionResult
    {
        try {
            if (! $pending->isPending()) {
                return ActionResult::error(409, 'not_pending', 'This action was already handled ('.$pending->status.'). It cannot be edited.', $pending);
            }
            $log = $pending->activityLog;
            if ($log === null) {
                return ActionResult::error(409, 'history_missing', 'The history record of this action no longer exists. For safety nothing was done.', $pending);
            }
            if (! $pending->claim(PendingStatus::Superseded)) {
                return ActionResult::error(409, 'not_pending', 'This action was already handled. It cannot be edited.', $pending->refresh());
            }
            $pending->discardApproval();
            $this->history->recordConfirmation($log, 'superseded', Outcome::Superseded);

            $request = new ValidationRequest(
                $this->ids->generate(), $pending->tool, $pending->action, $this->targets->canonicalize($target), $parameters,
            );
            $newLog = $this->history->startFollowUp($log, 'edit', 'edited', $pending->user_id);
            $this->history->recordCommand($newLog, $request, $target);
            $new = $this->hold->validateAndHold($newLog, $request, $pending->user_id, $pending);

            return new ActionResult(200, 'edited', $this->editMessage($pending, $request, $new), $this->toneFor($new), $new, $newLog->refresh(), $pending);
        } catch (Throwable $e) {
            return $this->failure($e, $pending);
        }
    }

    public function cancel(PendingAction $pending): ActionResult
    {
        try {
            if (! $pending->isPending()) {
                return ActionResult::error(409, 'not_pending', 'This action was already handled ('.$pending->status.'). It cannot be cancelled.', $pending);
            }
            $log = $pending->activityLog;
            if ($log === null) {
                return ActionResult::error(409, 'history_missing', 'The history record of this action no longer exists. For safety nothing was done.', $pending);
            }
            if (! $pending->claim(PendingStatus::Cancelled)) {
                return ActionResult::error(409, 'not_pending', 'This action was already handled.', $pending->refresh());
            }
            $pending->discardApproval();
            $this->history->recordConfirmation($log, 'cancelled', Outcome::Cancelled);

            return new ActionResult(200, 'cancelled', 'Cancelled. Nothing was executed.', 'neutral', $pending, $log->refresh());
        } catch (Throwable $e) {
            return $this->failure($e, $pending);
        }
    }

    /** Expired authorization or approval: not executed; identical command validated again as a new pending action. */
    private function reauthorize(PendingAction $pending, ActivityLog $log, string $what = 'authorization'): ActionResult
    {
        if (! $pending->claim(PendingStatus::Expired)) {
            return ActionResult::error(409, 'not_pending', 'This action was already handled. Nothing was executed.', $pending->refresh());
        }
        $this->history->recordConfirmation($log, 'expired', Outcome::Expired);

        $request = new ValidationRequest(
            $this->ids->generate(), $pending->tool, $pending->action, $pending->target, $pending->parameters ?? [],
        );
        $newLog = $this->history->startFollowUp($log, 'revalidate', 'revalidated', $pending->user_id);
        $this->history->recordCommand($newLog, $request, (string) ($log->target_original ?? $pending->target));
        $new = $this->hold->validateAndHold($newLog, $request, $pending->user_id, $pending);

        return new ActionResult(
            200, 'reauthorization_required',
            'The '.$what.' expired, so nothing was executed. The command was validated again ('.$new->decision.'); '.($new->decision === 'WARNING' ? 'choose again to continue.' : 'confirm again to continue.'),
            'warn', $new, $newLog->refresh(), $pending,
        );
    }

    /** Plain-language result of an edit: decision, what changed, which profile checked it and (not ALLOW) why. Display only. */
    private function editMessage(PendingAction $old, ValidationRequest $request, PendingAction $new): string
    {
        $parts = ['Edited command validated again: '.$new->decision.'. Nothing was executed.'];

        $changes = [];
        if ($old->target !== $request->target) {
            $changes[] = 'target '.$old->target.' → '.$request->target;
        }
        if (($old->parameters ?? []) !== $request->parameters) {
            $changes[] = 'parameters ['.implode(' ', $old->parameters ?? []).'] → ['.implode(' ', $request->parameters).']';
        }
        $parts[] = $changes === [] ? 'Nothing was changed.' : 'Changed: '.implode('; ', $changes).'.';

        $parts[] = $new->profile_id !== null
            ? 'Checked with Scope Enforcer profile '.$new->profile_id.($new->policy_version ? ' (policy '.$new->policy_version.')' : '').'.'
            : 'No Scope Enforcer profile was reported (treated as DENY).';

        if ($new->decision !== 'ALLOW') {
            $why = [];
            foreach ($new->reason_details ?? [] as $detail) {
                if (is_array($detail)) {
                    $why[] = \App\Support\ReasonText::for($detail);
                }
            }
            $why = $why !== [] ? $why : array_values(array_filter($new->reasons ?? [], 'is_string'));
            if ($why !== []) {
                $parts[] = 'Reason: '.implode(' ', array_slice(array_values(array_unique($why)), 0, 4));
            }
        }

        return implode(' ', $parts);
    }

    private function toneFor(PendingAction $pending): string
    {
        return match ($pending->decision) {
            'ALLOW' => 'ok',
            'WARNING' => 'warn',
            default => 'deny',
        };
    }

    private function failure(Throwable $e, PendingAction $pending): ActionResult
    {
        if ($e instanceof HistoryWriteException) {
            return ActionResult::error(500, 'history_error', 'Activity history could not be written. For safety nothing was executed.', $pending);
        }

        Log::error('recon.confirmation_error', ['exception' => $e::class]);

        return ActionResult::error(500, 'error', 'Unexpected error. Nothing was executed.', $pending);
    }
}
