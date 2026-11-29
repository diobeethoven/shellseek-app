<?php

namespace App\Services\Execution;

/**
 * Detects whether the binary of a CATALOGUED tool exists on this machine.
 *
 * It only detects and suggests. It never installs anything, never runs apt or
 * sudo, and the package name comes from the catalog (config/tools.php), never
 * from the LLM. A tool that is not in the catalog is never "missing" here and
 * never gets an install suggestion.
 */
final class ToolAvailability
{
    public function __construct(private readonly ToolCatalog $catalog) {}

    /** True only for a catalogued tool whose binary is absent or not executable. */
    public function isMissing(string $tool): bool
    {
        if (! $this->catalog->has($tool)) {
            return false;
        }

        $binary = $this->catalog->binary($tool);

        return $binary === null || ! str_starts_with($binary, '/') || ! is_file($binary) || ! is_executable($binary);
    }

    /** Plain text for the user to run themselves; null when no valid package is catalogued. */
    public function installSuggestion(string $tool): ?string
    {
        $package = $this->catalog->package($tool);

        return $package === null ? null : 'sudo apt install '.$package;
    }
}
