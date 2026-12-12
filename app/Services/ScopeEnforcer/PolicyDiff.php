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

    public const MAX_VALUE = 240;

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
            [$shownA, $shownB] = $kind === 'changed' ? $this->changedPair($a, $b) : [$this->short($a), $this->short($b)];
            $changes[] = ['path' => mb_substr($path, 0, 200), 'change' => $kind, 'a' => $kind === 'added' ? null : $shownA, 'b' => $kind === 'removed' ? null : $shownB];
        }
    }

    /**
     * Both sides of a changed value, so that the difference stays visible after shortening. A list shows only the
     * items the other side does not have; other long values start shortly before the first differing character.
     *
     * @return array{string, string}
     */
    private function changedPair(mixed $a, mixed $b): array
    {
        if (is_array($a) && is_array($b)) {
            $itemsA = array_map($this->encode(...), $a);
            $itemsB = array_map($this->encode(...), $b);
            $onlyA = array_values(array_diff($itemsA, $itemsB));
            $onlyB = array_values(array_diff($itemsB, $itemsA));
            // Same items in another order (or repeated) falls through to the plain comparison below.
            if ($onlyA !== [] || $onlyB !== []) {
                return [$this->only($onlyA), $this->only($onlyB)];
            }
        }

        $textA = $this->encode($a);
        $textB = $this->encode($b);
        if ($this->short($a) !== $this->short($b)) {
            return [$this->short($a), $this->short($b)];
        }
        $at = 0;
        $end = min(mb_strlen($textA), mb_strlen($textB));
        while ($at < $end && mb_substr($textA, $at, 1) === mb_substr($textB, $at, 1)) {
            $at++;
        }
        $from = max(0, $at - 40);

        return ['…'.mb_substr($textA, $from, self::MAX_VALUE), '…'.mb_substr($textB, $from, self::MAX_VALUE)];
    }

    /** @param list<string> $items */
    private function only(array $items): string
    {
        if ($items === []) {
            return 'no other items';
        }
        $text = 'only here ('.count($items).'): '.implode(', ', $items);

        return mb_strlen($text) > self::MAX_VALUE ? mb_substr($text, 0, self::MAX_VALUE).'…' : $text;
    }

    private function short(mixed $value): string
    {
        return mb_substr($this->encode($value), 0, self::MAX_VALUE);
    }

    private function encode(mixed $value): string
    {
        return (string) json_encode($value, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION);
    }
}
