<?php

namespace App\Services\Execution;

use Illuminate\Contracts\Config\Repository as Config;

/**
 * Read-only view of config/tools.php. It describes how a tool runs; it never
 * decides whether a command is allowed (that is the Scope Enforcer's job).
 *
 * A tool is "local" only when its entry says so. Anything else, including a
 * missing or misspelled `scope`, is a network tool, which is the safe default:
 * the target is then always part of argv.
 */
final class ToolCatalog
{
    /** The sentinel target of local tools. It is sent to and signed by the Scope Enforcer like any target. */
    public const LOCAL_TARGET = 'local';

    private const PACKAGE_PATTERN = '/^[a-z0-9][a-z0-9+.\-]{0,63}$/D';

    public function __construct(private readonly Config $config) {}

    /** @return array<string, mixed>|null */
    public function entry(string $tool): ?array
    {
        $entry = $this->config->get('tools.'.$tool);

        return is_array($entry) ? $entry : null;
    }

    public function has(string $tool): bool
    {
        return $this->entry($tool) !== null;
    }

    public function binary(string $tool): ?string
    {
        $binary = $this->entry($tool)['binary'] ?? null;

        return is_string($binary) ? $binary : null;
    }

    public function isLocal(string $tool): bool
    {
        return ($this->entry($tool)['scope'] ?? null) === 'local';
    }

    /** Text-only suggestion source. Never used to run anything. */
    public function package(string $tool): ?string
    {
        $package = $this->entry($tool)['package'] ?? null;

        return is_string($package) && preg_match(self::PACKAGE_PATTERN, $package) === 1 ? $package : null;
    }

    /**
     * The argument list that runs: [binary, ...parameters, target] for network
     * tools, [binary, ...parameters] for local tools.
     *
     * @param  list<string>  $parameters
     * @return list<string>
     */
    public function argv(string $tool, string $binary, array $parameters, string $target): array
    {
        return $this->isLocal($tool) ? [$binary, ...$parameters] : [$binary, ...$parameters, $target];
    }
}
