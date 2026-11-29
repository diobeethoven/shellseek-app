<?php

namespace App\Services\Execution;

use Illuminate\Contracts\Config\Repository as Config;
use Throwable;

/**
 * Runs the catalog's fixed `version_args` (e.g. `--version`) once, through the
 * same ProcessRunner (argv array, no shell). Used only after a command was
 * authorized and ran, and only while the kill switch is on. The arguments come
 * from config/tools.php, never from the user or the LLM, and the tool gets no
 * target.
 */
final class ProcessToolVersionProbe implements ToolVersionProbe
{
    private const TIMEOUT_SECONDS = 5.0;

    private const MAX_OUTPUT_BYTES = 4096;

    private const MAX_LENGTH = 120;

    public function __construct(
        private readonly ProcessRunner $runner,
        private readonly ToolCatalog $catalog,
        private readonly Config $config,
    ) {}

    public function probe(string $tool): ?string
    {
        try {
            if ($this->config->get('execution.enabled') !== true) {
                return null;
            }

            $binary = $this->catalog->binary($tool);
            $args = $this->catalog->entry($tool)['version_args'] ?? null;
            if ($binary === null || ! str_starts_with($binary, '/') || ! is_file($binary) || ! is_executable($binary)) {
                return null;
            }
            if (! is_array($args) || $args === [] || array_filter($args, fn ($a) => ! is_string($a) || $a === '' || str_contains($a, "\0")) !== []) {
                return null;
            }

            $outcome = $this->runner->run(
                [$binary, ...array_values($args)],
                self::TIMEOUT_SECONDS,
                self::MAX_OUTPUT_BYTES,
                (array) $this->config->get('execution.env'),
                (string) $this->config->get('execution.working_directory'),
            );
            if ($outcome->timedOut || $outcome->outputLimitExceeded) {
                return null;
            }

            foreach ([$outcome->stdout, $outcome->stderr] as $text) {
                foreach (preg_split('/\R/', $text) ?: [] as $line) {
                    $line = trim((string) preg_replace('/[^\x20-\x7E]/', '', $line));
                    if ($line !== '') {
                        return mb_substr($line, 0, self::MAX_LENGTH);
                    }
                }
            }

            return null;
        } catch (Throwable) {
            return null;
        }
    }
}
