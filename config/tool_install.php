<?php

/*
| Optional installation of a MISSING catalogued tool, offered at confirmation time.
|
| The application never runs as root and never starts a shell. When this switch is on, "Install and run" starts
|   sudo -n /usr/bin/apt-get install -y --no-install-recommends <package>
| as an argument array. It only works if the OPERATOR allowed exactly that command for this OS user in sudoers
| (`php artisan shellseek:tool-sudoers` prints the lines; nothing is written automatically). Without that
| rule sudo fails at once ("password required") and nothing is installed.
|
| The package name comes only from config/tools.php, never from the LLM or the browser. Default OFF: only the
| literal value `true` turns it on (same convention as EXECUTION_ENABLED).
*/
return [
    'enabled' => env('TOOL_INSTALL_ENABLED', false),

    'sudo' => '/usr/bin/sudo',
    'apt_get' => '/usr/bin/apt-get',

    // Install can be slow; the 60 s authorization may expire meanwhile (then the command is validated again).
    'timeout' => 300,
    'max_output_bytes' => 65536,
];
