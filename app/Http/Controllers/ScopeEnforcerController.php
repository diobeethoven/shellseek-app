<?php

namespace App\Http\Controllers;

use App\Models\ActivityLog;
use App\Services\Execution\ToolAvailability;
use App\Services\History\DecisionSummary;
use App\Services\ScopeEnforcer\ScopeEnforcerAdminClient;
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
    public function status(Request $request, SystemStatusService $status, ScopeEnforcerAdminClient $admin): View
    {
        $user = $request->user();

        // Last version seen on a validation result: NOT an official statement of the
        // active policy (GET /health only returns {"status":"ok"}). Own rows only.
        $lastSeen = ActivityLog::query()->visibleTo($user)->whereNotNull('policy_version')->latest('id')->first(['policy_version', 'profile_id', 'policy_sha256', 'created_at']);
        $lastValidation = ActivityLog::query()->visibleTo($user)->whereNotNull('decision')->latest('id')->value('created_at');

        return view('scope-enforcer.status', [
            'status' => $status->current(fresh: $request->boolean('refresh')),
            'host' => $this->host(),
            'official' => $admin->active(),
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

    /**
     * Read-only: the OFFICIAL active profile and every stored version, from the Scope Enforcer admin API
     * (display only; validation never uses it). Compared with the profile of this account's last
     * validation so a difference is visible. Upload, activate, archive and history are not built yet.
     */
    public function profiles(Request $request, ScopeEnforcerAdminClient $admin, \App\Services\Execution\ProfileToolSummary $toolSummary): View
    {
        $active = $admin->active();
        $policies = $admin->policies();

        $lastSeen = ActivityLog::query()->visibleTo($request->user())->whereNotNull('profile_id')->latest('id')
            ->first(['profile_id', 'policy_sha256', 'policy_version', 'created_at']);

        $pointer = $active->data['pointer'] ?? null;
        $runtime = $active->data['runtime'] ?? null;

        $byProfile = [];
        foreach ($policies->data['versions'] ?? [] as $version) {
            $byProfile[$version['profile_id']][] = $version;
        }
        ksort($byProfile);
        foreach ($byProfile as &$versions) {
            usort($versions, fn ($a, $b) => strnatcmp($b['version'], $a['version'])); // newest first
        }
        unset($versions);

        // tools of the ACTIVE version compared with this machine (display only)
        $activeTools = null;
        if (is_array($active->data['pointer'] ?? null)) {
            $detail = $admin->version($active->data['pointer']['profile_id'], $active->data['pointer']['version']);
            $activeTools = $detail->isOk() ? $toolSummary->summarize($detail->data['runtime_tools'] ?? []) : null;
        }

        return view('scope-enforcer.profiles', [
            'activeTools' => $activeTools,
            'active' => $active,
            'policies' => $policies,
            'byProfile' => $byProfile,
            'lastSeen' => $lastSeen,
            // the last validation was decided under something other than the official active profile
            'differsFromLastSeen' => $pointer !== null && $lastSeen !== null
                && ($lastSeen->profile_id !== $pointer['profile_id'] || ($lastSeen->policy_sha256 !== null && $lastSeen->policy_sha256 !== $pointer['sha256'])),
            // the running service did not load what the pointer says
            'runtimeDiffers' => $pointer !== null && $runtime !== null
                && ($runtime['profile_id'] !== $pointer['profile_id'] || $runtime['version'] !== $pointer['version'] || $runtime['sha256'] !== $pointer['sha256']),
        ]);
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
