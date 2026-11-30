<?php

namespace App\Http\Controllers;

use App\Models\ActivityLog;
use App\Services\History\Outcome;
use App\Services\Status\SystemStatusService;
use Illuminate\Http\Request;
use Illuminate\View\View;

class DashboardController extends Controller
{
    public function __invoke(Request $request, SystemStatusService $status): View
    {
        // Archived rows are excluded everywhere on the dashboard; deleted rows are gone.
        $user = $request->user();
        $byDecision = ActivityLog::query()
            ->visibleTo($user)
            ->active()
            ->whereNotNull('decision')
            ->selectRaw('decision, count(*) as total')
            ->groupBy('decision')
            ->pluck('total', 'decision');

        $executedOutcomes = [Outcome::Executed->value, Outcome::TimedOut->value, Outcome::OutputLimitExceeded->value];

        return view('dashboard', [
            'total' => ActivityLog::visibleTo($user)->active()->count(),
            'allow' => (int) ($byDecision['ALLOW'] ?? 0),
            'warning' => (int) ($byDecision['WARNING'] ?? 0),
            'deny' => (int) ($byDecision['DENY'] ?? 0),
            'failClosed' => ActivityLog::visibleTo($user)->active()->where('origin', 'fail_closed')->count(),
            'executed' => ActivityLog::visibleTo($user)->active()->whereIn('outcome', $executedOutcomes)->count(),
            'recent' => ActivityLog::query()->visibleTo($user)->active()->latest('id')->limit(10)->get(),
            'status' => $status->current(fresh: $request->boolean('refresh')),
            // Read-only configuration. Secret files are described by path, presence and permission bits only; never read.
            'scopeEnforcer' => config('scope_enforcer'),
            'llmConfig' => config('llm'),
            'execution' => config('execution'),
            'history' => config('history'),
            'warningApproval' => config('approval.enabled') === true,
            'secretFiles' => [
                'API token' => self::fileStatus((string) config('scope_enforcer.token_file')),
                'Signing secret' => self::fileStatus((string) config('scope_enforcer.signing_secret_file')),
            ],
            'signatureVerificationAvailable' => $status->signatureVerificationAvailable(),
        ]);
    }

    /**
     * @return array{path: string, present: bool, mode: ?string, secure: bool}
     */
    private static function fileStatus(string $path): array
    {
        clearstatcache(true, $path);
        $present = $path !== '' && is_file($path);
        $perms = $present ? @fileperms($path) : false;

        return [
            'path' => $path,
            'present' => $present,
            'mode' => $perms === false ? null : sprintf('%04o', $perms & 0777),
            'secure' => $perms !== false && ($perms & 0077) === 0,
        ];
    }
}
