<?php

namespace App\Services\ScopeEnforcer;

use stdClass;

/**
 * Display-only comparison of two stored policy versions: which rules were added, removed or changed. It never
 * decides anything and does not interpret a rule; the Scope Enforcer's own `diff_vs_active` (check only) and its
 * dry run are the authoritative views. What does not affect a decision is skipped: the technique catalogue and the
 * display-only labels (`sources`, `source`, `reason`, `description`), which would bury the real changes.
 */
final class PolicyDiff
{
    public const MAX_CHANGES = 200;

    private const SECTIONS = ['engagement', 'defaults', 'attack_scope_policy', 'tools', 'runtime', 'explicit_deny_tools'];

    /** Display-only labels: where a rule came from and why, never part of a decision. */
    private const LABELS = ['sources', 'source', 'reason', 'description'];

    /**
     * @return array{total: int, truncated: bool, changes: list<array{path: string, change: string, a: string|null, b: string|null}>}
     */
    public function compare(stdClass $a, stdClass $b): array
    {
        $changes = [];
        $total = 0;
        foreach (self::SECTIONS as $section) {
            $this->walk($a->{$section} ?? null, $b->{$section} ?? null, $section, $changes, $total);
        }

        return ['total' => $total, 'truncated' => $total > self::MAX_CHANGES, 'changes' => $changes];
    }

    /** @param list<array{path: string, change: string, a: string|null, b: string|null}> $changes */
    private function walk(mixed $a, mixed $b, string $path, array &$changes, int &$total): void
    {
        if ($a instanceof stdClass && $b instanceof stdClass) {
            $keys = array_unique([...array_keys(get_object_vars($a)), ...array_keys(get_object_vars($b))]);
            foreach ($keys as $key) {
                if (in_array((string) $key, self::LABELS, true)) {
                    continue;
                }
                $hasA = property_exists($a, (string) $key);
                $hasB = property_exists($b, (string) $key);
                $child = $path.'.'.$key;
                if ($hasA && $hasB) {
                    $this->walk($a->{$key}, $b->{$key}, $child, $changes, $total);
                } else {
                    $this->add($changes, $total, $child, $hasA ? 'removed' : 'added', $hasA ? $a->{$key} : null, $hasB ? $b->{$key} : null);
                }
            }

            return;
        }
        if ($this->encode($a) !== $this->encode($b)) {
            $this->add($changes, $total, $path, 'changed', $a, $b);
        }
    }

    /** @param list<array{path: string, change: string, a: string|null, b: string|null}> $changes */
    private function add(array &$changes, int &$total, string $path, string $kind, mixed $a, mixed $b): void
    {
        $total++;
        if (count($changes) < self::MAX_CHANGES) {
            $changes[] = ['path' => mb_substr($path, 0, 200), 'change' => $kind, 'a' => $kind === 'added' ? null : $this->short($a), 'b' => $kind === 'removed' ? null : $this->short($b)];
        }
    }

    private function short(mixed $value): string
    {
        return mb_substr($this->encode($value), 0, 240);
    }

    private function encode(mixed $value): string
    {
        return (string) json_encode($value, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION);
    }
}
