<?php

namespace App\Services\Recon;

use App\Services\Command\CommandParsingService;
use App\Services\Command\TargetCanonicalizer;
use App\Services\History\HistoryLogService;
use App\Services\History\HistoryWriteException;
use App\Services\Llm\LlmService;
use App\Services\ScopeEnforcer\Decision;
use App\Services\ScopeEnforcer\FailureCode;
use App\Services\ScopeEnforcer\ValidationRequest;
use App\Services\ScopeEnforcer\ValidationResult;
use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * Prepares one request (never executes):
 *
 *   instruction -> LLM -> parse -> Scope Enforcer -> pending action
 *
 * The decision (ALLOW, WARNING, DENY or fail-closed) is stored as a pending
 * action and shown with its reasons. Execution only happens later, after the
 * user chose Execute (ConfirmationService -> ExecutionGate -> ExecutionService).
 *
 * Every step is recorded BEFORE the next one starts; if the history cannot be
 * written the flow stops. Laravel makes no scope decision here.
 */
final class ReconPipeline
{
    public function __construct(
        private readonly HistoryLogService $history,
        private readonly LlmService $llm,
        private readonly CommandParsingService $parser,
        private readonly ActionHold $hold,
        private readonly WarningApprovalPolicy $warningApproval,
        private readonly TargetCanonicalizer $targets,
    ) {}

    /**
     * @param  int|null  $userId  owner of the history row and the pending action
     *                            only; it is never part of the request to the Scope Enforcer
     */
    public function prepare(string $instruction, ?int $userId = null): ReconOutcome
    {
        $log = null;

        try {
            $log = $this->history->start($instruction, $userId);

            // 1. LLM
            $llm = $this->llm->generateCommand($instruction);
            $this->history->recordLlm($log, $llm);
            if (! $llm->isSuccess()) {
                return new ReconOutcome(ReconStatus::LlmFailed, (string) $llm->message(), $log->id, $llm);
            }

            // 2. structure
            $parse = $this->parser->parse((string) $llm->content);
            $this->history->recordParse($log, $parse);
            if (! $parse->isSuccess()) {
                return new ReconOutcome(ReconStatus::ParseFailed, (string) $parse->message(), $log->id, $llm, $parse);
            }

            // 3. canonical target: the exact string the backend signs, so the
            //    same value is sent, verified and executed (no scope decision)
            $request = $this->withCanonicalTarget($parse->request);
            $this->history->recordTarget($log, $parse->request->target, $request->target);

            // 4. Scope Enforcer (sole decision maker) -> pending action
            $pending = $this->hold->validateAndHold($log, $request, $userId);

            [$status, $message] = match (true) {
                $pending->origin === ValidationResult::ORIGIN_FAIL_CLOSED => [
                    ReconStatus::FailClosed, (string) FailureCode::tryFrom((string) $pending->failure_code)?->message(),
                ],
                $pending->decision === Decision::Warning->value => [
                    ReconStatus::WarningHeld,
                    $this->warningApproval->isEnabled() && $pending->isApprovalCandidate()
                        ? 'WARNING: execution is held and nothing was executed. Read the reasons, then choose Continue (ask the Scope Enforcer for approval), Edit or Cancel.'
                        : 'WARNING: execution is held. Human approval is not available for this command; the command was not executed.',
                ],
                $pending->isAllowCandidate() => [
                    ReconStatus::AwaitingConfirmation,
                    'ALLOW: the command is ready. Nothing has been executed; choose Execute, Edit or Cancel.',
                ],
                default => [
                    ReconStatus::Denied, 'DENY: the Scope Enforcer rejected this command. It was not executed.',
                ],
            };

            return new ReconOutcome(
                $status, $message, $log->id, $llm, $parse, $request, null,
                warningApprovalEnabled: $this->warningApproval->isEnabled(), pending: $pending,
            );
        } catch (HistoryWriteException) {
            return new ReconOutcome(
                ReconStatus::HistoryError,
                'Activity history could not be written. For safety nothing was executed.',
                $log?->id,
            );
        } catch (Throwable $e) {
            Log::error('recon.pipeline_error', ['exception' => $e::class]);

            return new ReconOutcome(ReconStatus::Error, 'Unexpected error. Nothing was executed.', $log?->id);
        }
    }

    private function withCanonicalTarget(ValidationRequest $parsed): ValidationRequest
    {
        $canonical = $this->targets->canonicalize($parsed->target);

        return $canonical === $parsed->target
            ? $parsed
            : new ValidationRequest($parsed->requestId, $parsed->tool, $parsed->action, $canonical, $parsed->parameters);
    }
}
