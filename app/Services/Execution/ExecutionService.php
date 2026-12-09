<?php

namespace App\Services\Execution;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * Runs a command that already passed the ExecutionGate.
 *
 * - does nothing at all unless the kill switch execution.enabled is on
 *   (EXECUTION_ENABLED=true; default off), checked first on every call;
 * - accepts ONLY AuthorizedCommand (no other way in);
 * - binary comes from a fixed allowlist, argv = [binary, ...parameters, target]
 *   (a catalog tool with scope "local" runs [binary, ...parameters] and only with target "local");
 * - no shell, minimal environment, timeout and output cap;
 * - re-checks expiry right before starting; refuses to run as root.
 *
 * Refusals here are local safety invariants, not scope decisions.
 */
final class ExecutionService
{
    public const DISABLED_REASON = 'Execution is disabled on this machine (EXECUTION_ENABLED is not true). '
        .'The command was validated and authorized but not run.';

    public function __construct(
        private readonly ProcessRunner $runner,
        private readonly Config $config,
        private readonly ToolCatalog $catalog,
    ) {}

    public function run(AuthorizedCommand $command): ExecutionResult
    {
        $id = $command->requestId;

        try {
            // Kill switch first: read on every call, strict boolean only.
            if ($this->config->get('execution.enabled') !== true) {
                Log::info('execution.disabled', ['request_id' => $id]);

                return ExecutionResult::disabled($id, self::DISABLED_REASON);
            }

            $tool = $this->catalog->entry($command->tool);
            if ($tool === null || ! is_string($tool['binary'] ?? null)) {
                return $this->refuse($id, 'Tool "'.$command->tool.'" has no configured executable.');
            }

            $binary = $tool['binary'];
            if (! str_starts_with($binary, '/')) {
                return $this->refuse($id, 'Configured executable for "'.$command->tool.'" is not available.');
            }
            if (! is_file($binary) || ! is_executable($binary)) {
                // Not a safety refusal: the command was authorized and chosen, but the tool is not installed on this
                // machine (the Parrot OS host that runs tools; the Scope Enforcer on VM 2 never runs them).
                $package = $this->catalog->package($command->tool);
                Log::warning('execution.not_installed', ['request_id' => $id, 'tool' => $command->tool]);

                return ExecutionResult::notInstalled($id, $command->tool,
                    'Command not found: "'.$command->tool.'" is not installed on this machine (the Parrot OS host that runs tools; '
                    .'the Scope Enforcer on VM 2 does not run tools). Looked for '.$binary.'. No process was started.'
                    .($package === null ? '' : ' Install it with: sudo apt install '.$package.'.'),
                    $this->catalog->argv($command->tool, $binary, $command->parameters, $command->target));
            }

            if ($command->target === '' || str_starts_with($command->target, '-')) {
                return $this->refuse($id, 'Target must not be empty or start with "-".');
            }

            // The sentinel "local" belongs to local tools only. These are local
            // safety invariants (never an argv that was not meant), not scope
            // decisions; the signed command was already bound by the gate.
            $isLocal = $this->catalog->isLocal($command->tool);
            if ($isLocal && $command->target !== ToolCatalog::LOCAL_TARGET) {
                return $this->refuse($id, 'Local tool "'.$command->tool.'" only runs with target "'.ToolCatalog::LOCAL_TARGET.'".');
            }
            if (! $isLocal && strtolower($command->target) === ToolCatalog::LOCAL_TARGET) {
                return $this->refuse($id, 'Target "'.ToolCatalog::LOCAL_TARGET.'" is reserved for local tools.');
            }

            foreach ([$command->target, ...$command->parameters] as $arg) {
                if (str_contains($arg, "\0")) {
                    return $this->refuse($id, 'Arguments must not contain NUL bytes.');
                }
            }

            if (! function_exists('posix_geteuid') || posix_geteuid() === 0) {
                return $this->refuse($id, 'Refusing to execute as root (or effective user unknown).');
            }

            if (Carbon::now()->getTimestamp() >= $command->expiresAt) {
                return $this->refuse($id, 'Authorization expired before execution; validate again.');
            }

            $argv = $this->catalog->argv($command->tool, $binary, $command->parameters, $command->target);
            $timeout = (float) min((int) ($tool['timeout'] ?? 0), (int) $this->config->get('execution.max_timeout'));
            if ($timeout <= 0) {
                return $this->refuse($id, 'Invalid timeout configuration.', $argv);
            }

            $cwd = (string) $this->config->get('execution.working_directory');
            if (! is_dir($cwd) && ! @mkdir($cwd, 0700, true) && ! is_dir($cwd)) {
                return $this->refuse($id, 'Working directory is not available.', $argv);
            }

            $outcome = $this->runner->run(
                $argv,
                $timeout,
                (int) $this->config->get('execution.max_output_bytes'),
                (array) $this->config->get('execution.env'),
                $cwd,
            );

            $status = match (true) {
                $outcome->timedOut => ExecutionStatus::TimedOut,
                $outcome->outputLimitExceeded => ExecutionStatus::OutputLimitExceeded,
                default => ExecutionStatus::Completed,
            };

            return new ExecutionResult($id, $status, $argv, $outcome->exitCode, $outcome->stdout, $outcome->stderr, $outcome->durationMs);
        } catch (Throwable $e) {
            Log::error('execution.error', ['request_id' => $id, 'exception' => $e::class]);

            return new ExecutionResult($id, ExecutionStatus::Error, [], reason: 'Unexpected error during execution.');
        }
    }

    private function refuse(string $id, string $reason, array $argv = []): ExecutionResult
    {
        Log::warning('execution.refused', ['request_id' => $id, 'reason' => $reason]);

        return ExecutionResult::refused($id, $reason, $argv);
    }
}
