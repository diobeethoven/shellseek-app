<?php

namespace App\Http\Controllers;

use App\Models\ActivityLog;
use App\Services\Execution\ToolAvailability;
use App\Services\History\DecisionSummary;
use App\Services\Status\SystemStatusService;
use Illuminate\Http\Request;
use Illuminate\View\View;

/**
 * The "Scope Enforcer" tab: four read-only pages (Status, Known tools, Decision
 * summary, Profiles). Everything shown already exists in the application; the
 * pages never validate, execute or change anything, and show no secrets and no
 * file paths. The Scope Enforcer on VM 2 stays the only decision maker.
 */
class ScopeEnforcerController extends Controller
{
    public function status(Request $request, SystemStatusService $status): View
    {
        $user = $request->user();

        // Last version seen on a validation result: NOT an official statement of the
        // active policy (GET /health only returns {"status":"ok"}). Own rows only.
        $lastSeen = ActivityLog::query()->visibleTo($user)->whereNotNull('policy_version')->latest('id')->first(['policy_version', 'profile_id', 'policy_sha256', 'created_at']);
        $lastValidation = ActivityLog::query()->visibleTo($user)->whereNotNull('decision')->latest('id')->value('created_at');

        return view('scope-enforcer.status', [
            'status' => $status->current(fresh: $request->boolean('refresh')),
            'host' => $this->host(),
            'policyVersion' => $lastSeen?->policy_version,
            'profileId' => $lastSeen?->profile_id,
            'policySha256' => $lastSeen?->policy_sha256,
            'lastValidation' => $lastValidation,
        ]);
    }

    public function tools(ToolAvailability $availability): View
    {
        $tools = [];
        foreach ((array) config('tools') as $name => $tool) {
            if (! is_string($name) || ! is_array($tool)) {
                continue;
            }
            // Only name, action and target kind (+ whether the binary exists). No binary path,
            // timeout, package, version arguments or LLM hint.
            $tools[] = [
                'name' => $name,
                'action' => is_string($tool['action'] ?? null) ? $tool['action'] : null,
                'scope' => ($tool['scope'] ?? null) === 'local' ? 'local' : 'network',
                'target' => is_string($tool['target'] ?? null) ? $tool['target'] : null,
                'installed' => ! $availability->isMissing($name),
            ];
        }

        return view('scope-enforcer.tools', ['tools' => $tools]);
    }

    public function decisions(Request $request, DecisionSummary $summary): View
    {
        return view('scope-enforcer.decisions', ['summary' => $summary->for($request->user())]);
    }

    public function profiles(): View
    {
        return view('scope-enforcer.profiles');
    }

    /** host[:port] only, never a path or credentials. */
    private function host(): ?string
    {
        $url = parse_url((string) config('scope_enforcer.base_url'));
        if (! is_array($url) || ! isset($url['host'])) {
            return null;
        }

        return $url['host'].(isset($url['port']) ? ':'.$url['port'] : '');
    }
}
