<?php

/*
|--------------------------------------------------------------------------
| Command execution (only for commands that passed the ExecutionGate)
|--------------------------------------------------------------------------
| Per-tool binaries and timeouts live in config/tools.php. A tool missing
| there can never run, even if it was ALLOWed.
*/

return [

    // Operational kill switch, OFF by default. Only the literal value
    // EXECUTION_ENABLED=true turns it on; anything else (missing, empty,
    // 1, yes, on, typos) keeps execution off (fail-closed). When off, the
    // whole flow still runs (LLM, Scope Enforcer, signature check) but no
    // process is ever started. It can only forbid, never permit.
    'enabled' => env('EXECUTION_ENABLED', false) === true,

    // Hard upper bound for any process (seconds). Backend policy: nmap max 300 s.
    'max_timeout' => 300,

    // Combined stdout+stderr cap. The process is stopped when exceeded.
    'max_output_bytes' => 1024 * 1024,

    'working_directory' => storage_path('app/executions'),

    // The child process gets ONLY these variables (nothing from .env).
    'env' => [
        'PATH' => '/usr/bin:/bin',
        'LANG' => 'C.UTF-8',
        // Some tools (amass, subfinder, theHarvester) write their own config/data under $HOME and fail without it.
        // It points at the app's private working directory (mode 0700), never at the operator's real home.
        'HOME' => storage_path('app/executions'),
    ],

];
