<?php

namespace App\Services\History;

use App\Models\ActivityLog;
use App\Models\User;
use Carbon\CarbonInterface;
use Illuminate\Support\Facades\DB;
use Throwable;

/**
 * Read-only aggregates of the activity history for the "Scope Enforcer" tab.
 *
 * Scope follows the Log and Dashboard rules: only the signed-in account's own
 * rows (visibleTo) that are not archived (active). A row without a decision
 * (LLM or parse failure, never sent to the Scope Enforcer) is counted as
 * "none", never as an allow or a deny. Nothing here validates or decides.
 */
final class DecisionSummary
{
    public const DECISIONS = ['ALLOW', 'WARNING', 'DENY'];

    public const TOP_TOOLS = 15;

    public const TOP_REASONS = 5;

    /**
     * @return array{
     *     windows: array<string, array<string, int>>,
     *     tools: list<array{tool: string, ALLOW: int, WARNING: int, DENY: int, none: int, total: int}>,
     *     tools_hidden: int,
     *     profiles: list<array{profile: string|null, ALLOW: int, WARNING: int, DENY: int, none: int, total: int}>,
     *     reasons: list<array{reason: string, total: int}>|null
     * }
     */
    public function for(?User $user, ?CarbonInterface $now = null): array
    {
        $now ??= now();

        return [
            'windows' => $this->windows($user, $now),
            ...$this->tools($user),
            'profiles' => $this->profiles($user),
            'reasons' => $this->reasons($user),
        ];
    }

    /** Counts per decision for the last 24 hours, the last 7 days and all time. */
    private function windows(?User $user, CarbonInterface $now): array
    {
        $empty = fn () => ['ALLOW' => 0, 'WARNING' => 0, 'DENY' => 0, 'none' => 0, 'total' => 0];
        $out = ['24h' => $empty(), '7d' => $empty(), 'all' => $empty()];

        $rows = ActivityLog::query()->visibleTo($user)->active()
            ->selectRaw(
                'decision, count(*) as total, sum(case when created_at >= ? then 1 else 0 end) as d7, sum(case when created_at >= ? then 1 else 0 end) as h24',
                [$now->copy()->subDays(7)->toDateTimeString(), $now->copy()->subDay()->toDateTimeString()],
            )
            ->groupBy('decision')
            ->get();

        foreach ($rows as $row) {
            $key = in_array($row->decision, self::DECISIONS, true) ? $row->decision : 'none';
            foreach (['24h' => 'h24', '7d' => 'd7', 'all' => 'total'] as $window => $column) {
                $out[$window][$key] += (int) $row->{$column};
                $out[$window]['total'] += (int) $row->{$column};
            }
        }

        return $out;
    }

    /** @return array{tools: list<array<string, mixed>>, tools_hidden: int} */
    private function tools(?User $user): array
    {
        $rows = ActivityLog::query()->visibleTo($user)->active()
            ->whereNotNull('tool')->where('tool', '!=', '')
            ->selectRaw('tool, decision, count(*) as total')
            ->groupBy('tool', 'decision')
            ->get();

        $byTool = [];
        foreach ($rows as $row) {
            $key = in_array($row->decision, self::DECISIONS, true) ? $row->decision : 'none';
            $byTool[$row->tool] ??= ['tool' => (string) $row->tool, 'ALLOW' => 0, 'WARNING' => 0, 'DENY' => 0, 'none' => 0, 'total' => 0];
            $byTool[$row->tool][$key] += (int) $row->total;
            $byTool[$row->tool]['total'] += (int) $row->total;
        }

        $sorted = array_values($byTool);
        usort($sorted, fn ($a, $b) => [$b['total'], $a['tool']] <=> [$a['total'], $b['tool']]);

        return ['tools' => array_slice($sorted, 0, self::TOP_TOOLS), 'tools_hidden' => max(0, count($sorted) - self::TOP_TOOLS)];
    }

    /**
     * Decisions per policy profile the backend reported (null = rows from before it was reported,
     * or requests that never reached the Scope Enforcer).
     *
     * @return list<array<string, mixed>>
     */
    private function profiles(?User $user): array
    {
        $rows = ActivityLog::query()->visibleTo($user)->active()
            ->selectRaw('profile_id, decision, count(*) as total')
            ->groupBy('profile_id', 'decision')
            ->get();

        $by = [];
        foreach ($rows as $row) {
            $key = $row->profile_id ?? '';
            $decision = in_array($row->decision, self::DECISIONS, true) ? $row->decision : 'none';
            $by[$key] ??= ['profile' => $row->profile_id, 'ALLOW' => 0, 'WARNING' => 0, 'DENY' => 0, 'none' => 0, 'total' => 0];
            $by[$key][$decision] += (int) $row->total;
            $by[$key]['total'] += (int) $row->total;
        }

        $sorted = array_values($by);
        // known profiles first (alphabetical), the "not available" bucket last
        usort($sorted, fn ($a, $b) => [$a['profile'] === null, (string) $a['profile']] <=> [$b['profile'] === null, (string) $b['profile']]);

        return $sorted;
    }

    /**
     * The most frequent reasons of WARNING and DENY rows, counted in the database
     * with SQLite's json_each (one query, no rows loaded into PHP). Reasons are
     * grouped as stored (text from the Scope Enforcer, not normalised), so a
     * reason that embeds a number counts per distinct text.
     *
     * @return list<array{reason: string, total: int}>|null null when the aggregate is not available
     */
    private function reasons(?User $user): ?array
    {
        if ($user === null) {
            return [];
        }

        try {
            if (DB::connection()->getDriverName() !== 'sqlite') {
                return null;
            }

            $rows = DB::select(
                "select j.value as reason, count(*) as total
                 from activity_logs a, json_each(a.reasons) j
                 where a.user_id = ? and a.archived_at is null
                   and a.decision in ('WARNING', 'DENY')
                   and json_valid(a.reasons) = 1 and j.type = 'text'
                 group by j.value
                 order by total desc, j.value asc
                 limit ".self::TOP_REASONS,
                [$user->id],
            );

            return array_map(fn ($r) => ['reason' => (string) $r->reason, 'total' => (int) $r->total], $rows);
        } catch (Throwable) {
            return null;
        }
    }
}
