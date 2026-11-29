<?php

namespace App\Services\Recon;

use App\Models\ActivityLog;
use App\Models\PendingAction;
use App\Services\Execution\ToolAvailability;
use App\Services\Execution\ToolCatalog;
use App\Services\ScopeEnforcer\ValidationResult;
use Illuminate\Contracts\Config\Repository as Config;

/**
 * The JSON contract of the confirmation routes (docs/frontend-contract.md).
 *
 * Never contains the authorization or its signature. reasons, reason_details
 * and checks are for display only.
 */
class ActionPresenter
{
    public const NO_DETAILS_NOTICE = 'No detailed reasons from the Scope Enforcer.';

    public function __construct(
        private readonly Config $config,
        private readonly ToolCatalog $catalog,
        private readonly ToolAvailability $availability,
        private readonly WarningApprovalPolicy $approvalPolicy,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function payload(?PendingAction $pending, string $status, string $message, ?ActivityLog $log = null, ?PendingAction $previous = null): array
    {
        $log ??= $pending?->activityLog;
        $executed = $log !== null && $log->execution_status !== null && $pending?->status === 'executed';

        return [
            'status' => $status,
            'message' => $message,
            'pending_id' => $pending?->id,
            'pending_status' => $pending?->status,
            'parent_id' => $pending?->parent_id,
            'previous_pending_id' => $previous?->id,
            'decision' => $pending?->decision,
            'risk_level' => $pending?->risk_level,
            'fail_closed' => $pending?->origin === 'fail_closed',
            'command' => $pending === null ? null : $this->command($pending),
            'reasons' => $pending?->reasons ?? [],
            'reason_details' => $pending?->reason_details ?? [],
            'checks' => $pending?->checks ?? [],
            'reason_notice' => $this->notice($pending),
            'expires_at' => $pending?->expires_at === null ? null : date(DATE_ATOM, $pending->expires_at),
            'expires_at_unix' => $pending?->expires_at,
            'allowed_actions' => $this->allowedActions($pending),
            'approval' => $this->approval($pending),
            'tool_not_installed' => $this->toolNotInstalled($pending),
            'policy_version' => $pending?->policy_version,
            'execution_enabled' => $this->config->get('execution.enabled') === true,
            'log_id' => $log?->id,
            'result_url' => $log === null ? null : route('recon.show', $log),
            'result' => $executed ? [
                'execution_status' => $log->execution_status,
                'exit_code' => $log->exit_code,
                'stdout' => $log->stdout,
                'stderr' => $log->stderr,
                'duration_ms' => $log->execution_duration_ms,
                'reason' => $log->execution_reason,
            ] : null,
        ];
    }

    /** @return list<string> subset of approve|execute|edit|cancel */
    public function allowedActions(?PendingAction $pending): array
    {
        if ($pending === null || ! $pending->isPending()) {
            return [];
        }

        $enabled = $this->approvalPolicy->isEnabled();

        // "Continue" (approve) only for a WARNING the Scope Enforcer reported as approvable, with the switch on.
        if ($enabled && $pending->isApprovalCandidate()) {
            return ['approve', 'edit', 'cancel'];
        }

        // A catalogued tool whose binary is missing cannot be executed here. An approved WARNING is
        // executable like an ALLOW, but only while the switch is on.
        $executable = $pending->isAllowCandidate() || ($enabled && $pending->isApproved());
        $canExecute = $executable && ! $this->availability->isMissing($pending->tool);

        return $canExecute ? ['execute', 'edit', 'cancel'] : ['edit', 'cancel'];
    }

    /**
     * Display summary of the human-approval state; never the signed authorization. Null when the feature is off.
     *
     * @return array{enabled: bool, approvable: bool|null, approved: bool, approved_by: string|null, approved_at: string|null, policy_changed: bool|null, profile_id: string|null}|null
     */
    public function approval(?PendingAction $pending): ?array
    {
        if ($pending === null || $pending->decision !== 'WARNING' || ! $this->approvalPolicy->isEnabled()) {
            return null;
        }
        $grant = $pending->approvalGrant();

        return [
            'enabled' => true,
            'approvable' => $pending->approvable,
            'approved' => $grant !== null,
            'approved_by' => $grant?->approvedBy,
            'approved_at' => $grant === null ? null : $pending->approved_at?->toAtomString(),
            'policy_changed' => $grant?->policyChanged,
            'profile_id' => $grant?->profileId,
        ];
    }

    /**
     * Set only for a still-pending ALLOW or WARNING whose catalogued binary is
     * missing. DENY, fail-closed and uncatalogued tools never get an install
     * suggestion. The suggestion is plain text for the user to run themselves;
     * the package name comes from the catalog, never from the LLM.
     *
     * @return array{tool: string, message: string, package: string|null, install_suggestion: string|null}|null
     */
    public function toolNotInstalled(?PendingAction $pending): ?array
    {
        if ($pending === null || ! $pending->isPending()
            || $pending->origin !== ValidationResult::ORIGIN_BACKEND
            || ! in_array($pending->decision, ['ALLOW', 'WARNING'], true)
            || ! $this->availability->isMissing($pending->tool)) {
            return null;
        }

        $suggestion = $this->availability->installSuggestion($pending->tool);

        return [
            'tool' => $pending->tool,
            'message' => 'The tool "'.$pending->tool.'" is not installed on this machine, so Execute is unavailable.'
                .($suggestion === null ? '' : ' Install it yourself in a terminal ('.$suggestion.'), then reload this page.'),
            'package' => $this->catalog->package($pending->tool),
            'install_suggestion' => $suggestion,
        ];
    }

    /**
     * The exact argument list that would run (binary from the tool catalog,
     * then parameters, then target) and the same as one display line.
     *
     * @return array<string, mixed>
     */
    private function command(PendingAction $pending): array
    {
        $binary = $this->catalog->binary($pending->tool);
        $argv = $this->catalog->argv($pending->tool, $binary ?? $pending->tool, $pending->parameters ?? [], $pending->target);

        return [
            'tool' => $pending->tool,
            'action' => $pending->action,
            'target' => $pending->target,
            'parameters' => $pending->parameters ?? [],
            'argv' => $argv,
            'line' => implode(' ', $argv),
        ];
    }

    private function notice(?PendingAction $pending): ?string
    {
        if ($pending === null) {
            return null;
        }

        $none = ($pending->reasons ?? []) === [] && ($pending->reason_details ?? []) === [] && ($pending->checks ?? []) === [];

        return $none ? self::NO_DETAILS_NOTICE : null;
    }
}
