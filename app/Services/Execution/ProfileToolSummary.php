<?php

namespace App\Services\Execution;

/**
 * Compares the tools a policy version can decide on (from the Scope Enforcer) with this machine:
 *   - installed:    in the tool catalog and the binary is present on this machine (Parrot OS, which runs the tools);
 *   - missing:      in the catalog but the binary is absent (with the catalog package, as text);
 *   - unknown:      not in the tool catalog, so this application cannot run it at all (it is still decided by the Scope Enforcer).
 *
 * Display and, on request, installation of the MISSING catalogued tools through ToolInstaller. It never changes a decision
 * and never reads the policy rules; only the tool names it is given.
 */
final class ProfileToolSummary
{
    public function __construct(
        private readonly ToolCatalog $catalog,
        private readonly ToolAvailability $availability,
        private readonly ToolInstaller $installer,
    ) {}

    /**
     * @param  list<string>  $tools
     * @return array{total: int, installed: list<string>, missing: list<array{tool: string, package: string|null, suggestion: string|null}>, unknown: list<string>, can_install: bool}
     */
    public function summarize(array $tools): array
    {
        $installed = [];
        $missing = [];
        $unknown = [];

        foreach (array_values(array_unique($tools)) as $tool) {
            if (! $this->catalog->has($tool)) {
                $unknown[] = $tool;
            } elseif ($this->availability->isMissing($tool)) {
                $missing[] = ['tool' => $tool, 'package' => $this->catalog->package($tool), 'suggestion' => $this->availability->installSuggestion($tool)];
            } else {
                $installed[] = $tool;
            }
        }

        return [
            'total' => count($installed) + count($missing) + count($unknown),
            'installed' => $installed,
            'missing' => $missing,
            'unknown' => $unknown,
            'can_install' => $missing !== [] && $this->installer->enabled(),
        ];
    }

    /**
     * Installs every MISSING catalogued tool of the list, one package at a time, and counts the outcomes. Already installed
     * tools are counted, not touched. Stops nothing on a failure: each tool gets its own result.
     *
     * @param  list<string>  $tools
     * @return array{already: int, installed: int, failed: int, unknown: int, results: list<array{tool: string, status: string, message: string}>}
     */
    public function installMissing(array $tools): array
    {
        $count = ['already' => 0, 'installed' => 0, 'failed' => 0, 'unknown' => 0, 'results' => []];

        foreach (array_values(array_unique($tools)) as $tool) {
            if (! $this->catalog->has($tool)) {
                $count['unknown']++;

                continue;
            }
            if (! $this->availability->isMissing($tool)) {
                $count['already']++;

                continue;
            }
            $result = $this->installer->install($tool);
            $count[$result->succeeded() ? 'installed' : 'failed']++;
            $count['results'][] = ['tool' => $tool, 'status' => $result->status, 'message' => $result->message];
        }

        return $count;
    }
}
