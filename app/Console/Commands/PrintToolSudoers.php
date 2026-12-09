<?php

namespace App\Console\Commands;

use App\Services\Execution\ToolCatalog;
use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository as Config;

/**
 * PRINTS the sudoers lines that let the OS user running ShellSeek install exactly the catalogued packages and nothing
 * else. It writes nothing and changes no system file: the operator reviews the text, saves it as a sudoers drop-in
 * (visudo -cf, then sudo install -m 440) and decides whether to enable TOOL_INSTALL_ENABLED.
 */
class PrintToolSudoers extends Command
{
    protected $signature = 'shellseek:tool-sudoers {--user= : OS user that runs the app (default: the current user)}';

    protected $description = 'Print (never write) the sudoers lines for installing the catalogued tool packages';

    public function handle(Config $config, ToolCatalog $catalog): int
    {
        $user = (string) ($this->option('user') ?: (function_exists('posix_getpwuid') ? (posix_getpwuid(posix_geteuid())['name'] ?? '') : ''));
        if (preg_match('/^[a-z_][a-z0-9_-]{0,31}$/', $user) !== 1) {
            $this->error('Could not determine a valid OS user name; pass --user=<name>.');

            return self::FAILURE;
        }

        $sudoApt = (string) $config->get('tool_install.apt_get');
        $packages = [];
        foreach (array_keys((array) $config->get('tools')) as $tool) {
            $package = $catalog->package((string) $tool);
            if ($package !== null) {
                $packages[$package] = true;
            }
        }
        ksort($packages);

        $this->line('# /etc/sudoers.d/shellseek-tools  (printed by shellseek:tool-sudoers; review before installing)');
        $this->line('# Allows ONLY these exact apt-get commands for '.$user.', without a password.');
        foreach (array_keys($packages) as $package) {
            $this->line($user.' ALL=(root) NOPASSWD: '.$sudoApt.' install -y --no-install-recommends '.$package);
        }
        $this->newLine();
        $this->line('# Install it yourself, for example (on VM 1): save the lines above to a file, then');
        $this->line('#   sudo visudo -cf <file>   &&   sudo install -m 440 -o root -g root <file> /etc/sudoers.d/shellseek-tools');
        $this->line('# and set TOOL_INSTALL_ENABLED=true in .env. Nothing was written by this command.');

        return self::SUCCESS;
    }
}
