<?php

namespace App\Services\Execution;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * Installs the package of a MISSING catalogued tool, only after the user asked for it.
 *
 * Safety invariants:
 * - off unless tool_install.enabled is exactly true (default off), read on every call;
 * - the package name comes only from the catalog (config/tools.php) and must match a strict pattern, never the LLM or the browser;
 * - never runs as root; starts `sudo -n apt-get install -y --no-install-recommends <package>` as an argument
 *   array through the ProcessRunner (no shell). `sudo -n` never asks for a password, so it works only if the
 *   operator allowed exactly that command in sudoers (see `shellseek:tool-sudoers`);
 * - changes no system configuration and runs nothing else.
 *
 * It does not decide scope: whether the command may run stays with the Scope Enforcer and the ExecutionGate.
 */
final class ToolInstaller
{
    public function __construct(
        private readonly ProcessRunner $runner,
        private readonly Config $config,
        private readonly ToolCatalog $catalog,
        private readonly ToolAvailability $availability,
    ) {}

    /** True when the operator switched installing on (TOOL_INSTALL_ENABLED is exactly true). */
    public function enabled(): bool
    {
        return $this->config->get('tool_install.enabled') === true;
    }

    /** True when an install attempt is possible at all: switch on, catalogued tool with a valid package. */
    public function canInstall(string $tool): bool
    {
        return $this->config->get('tool_install.enabled') === true
            && $this->catalog->has($tool)
            && $this->catalog->package($tool) !== null;
    }

    public function install(string $tool): InstallResult
    {
        try {
            if ($this->config->get('tool_install.enabled') !== true) {
                return new InstallResult('disabled', 'Installing tools from the application is switched off (TOOL_INSTALL_ENABLED is not true). Install the package yourself in a terminal.');
            }
            if (! $this->catalog->has($tool)) {
                return new InstallResult('not_catalogued', 'The tool "'.$tool.'" is not in the tool catalog, so nothing can be installed for it.');
            }
            $package = $this->catalog->package($tool);
            if ($package === null) {
                return new InstallResult('no_package', 'The catalog has no valid package name for "'.$tool.'", so nothing was installed.');
            }
            if (! $this->availability->isMissing($tool)) {
                return new InstallResult('already_installed', 'The tool "'.$tool.'" is already installed.', $package);
            }
            if (! function_exists('posix_geteuid') || posix_geteuid() === 0) {
                return new InstallResult('refused', 'Refusing to install as root (or effective user unknown). Run the application as a normal user.', $package);
            }

            $sudo = (string) $this->config->get('tool_install.sudo');
            $apt = (string) $this->config->get('tool_install.apt_get');
            foreach ([$sudo, $apt] as $binary) {
                if (! str_starts_with($binary, '/') || ! is_file($binary) || ! is_executable($binary)) {
                    return new InstallResult('refused', 'The installer needs '.$binary.', which is not available on this machine.', $package);
                }
            }

            $outcome = $this->runner->run(
                [$sudo, '-n', $apt, 'install', '-y', '--no-install-recommends', $package],
                (float) $this->config->get('tool_install.timeout'),
                (int) $this->config->get('tool_install.max_output_bytes'),
                (array) $this->config->get('execution.env'),
                (string) $this->config->get('execution.working_directory'),
            );
            $output = trim($outcome->stdout."\n".$outcome->stderr);

            if ($outcome->timedOut) {
                return new InstallResult('timed_out', 'Installing "'.$package.'" took too long and was stopped.', $package, null, $output, $outcome->durationMs);
            }
            if ($outcome->exitCode !== 0) {
                // `sudo -n` cannot ask for a password: this means the sudoers rule for this command is missing.
                if (str_contains($output, 'a password is required') || str_contains($output, 'a terminal is required')) {
                    return new InstallResult('sudo_not_ready',
                        'sudo needs a password for this command, so nothing was installed. Allow exactly this command for this user '
                        .'in sudoers (php artisan shellseek:tool-sudoers prints the lines), or install the package yourself.',
                        $package, $outcome->exitCode, $output, $outcome->durationMs);
                }

                return new InstallResult('failed', 'Installing "'.$package.'" failed (exit code '.($outcome->exitCode ?? 'n/a').').', $package, $outcome->exitCode, $output, $outcome->durationMs);
            }
            if ($this->availability->isMissing($tool)) {
                return new InstallResult('failed', 'The package "'.$package.'" was installed, but the expected binary '.($this->catalog->binary($tool) ?? '').' is still not there.', $package, 0, $output, $outcome->durationMs);
            }

            Log::info('tool_install.installed', ['tool' => $tool, 'package' => $package]);

            return new InstallResult('installed', 'Installed "'.$package.'".', $package, 0, $output, $outcome->durationMs);
        } catch (Throwable $e) {
            Log::error('tool_install.error', ['tool' => $tool, 'exception' => $e::class]);

            return new InstallResult('failed', 'Unexpected error while installing; nothing more was done.');
        }
    }
}
