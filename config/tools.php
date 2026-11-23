<?php

/*
|--------------------------------------------------------------------------
| Tool catalog (PROVISIONAL)
|--------------------------------------------------------------------------
| The list of recon tools ShellSeek knows about. The research on which tools,
| actions and flags are acceptable is still ongoing; update this file with
| the results. No code change is needed to add, remove or describe a tool.
|
| What this catalog is used for:
|   - prompt guidance for the LLM (action name, target kind, hint);
|   - the absolute binary + timeout used if (and only if) the Scope Enforcer
|     ALLOWs a command and the ExecutionGate verifies its authorization.
|
| What it is NOT: a policy. Laravel never accepts or rejects a command based
| on this file. Commands for tools that are not listed are still sent to the
| Scope Enforcer (which decides); they simply cannot be executed locally.
|
| Fields:
|   action   action name to use in the request
|   target   what the target is (shown to the LLM), e.g. "an IP address"
|   hint     optional extra guidance for the LLM about parameters
|   binary   absolute path of the executable
|   timeout  seconds (capped by execution.max_timeout)
|
| argv is always [binary, ...parameters, target]. Binaries are not
| configurable through .env on purpose.
*/

return [

    'nmap' => [
        'action' => 'service_detection',
        'target' => 'an IP address',
        'hint' => 'Use action "service_detection" (always with "-sV") to detect service versions; use action "port_scan" (without "-sV") only to list open ports. Each option and its value are separate list items, e.g. ["-sV", "-p", "80,443"], never joined like "-p80".',
        'binary' => '/usr/bin/nmap',
        'timeout' => 300,
    ],

    'whois' => [
        'action' => 'domain_lookup',
        'target' => 'a domain name or an IP address',
        'hint' => 'Usually no parameters: [].',
        'binary' => '/usr/bin/whois',
        'timeout' => 30,
    ],

    'dig' => [
        'action' => 'dns_lookup',
        'target' => 'a domain name',
        'hint' => 'The record type is "-t" followed by the type as separate items, e.g. ["-t", "MX"]. Usually no parameters: [].',
        'binary' => '/usr/bin/dig',
        'timeout' => 30,
    ],

    'nslookup' => [
        'action' => 'dns_lookup',
        'target' => 'a domain name',
        'hint' => 'Plain form only: parameters [].',
        'binary' => '/usr/bin/nslookup',
        'timeout' => 30,
    ],

    'host' => [
        'action' => 'dns_lookup',
        'target' => 'a domain name',
        'hint' => 'Usually no parameters: [].',
        'binary' => '/usr/bin/host',
        'timeout' => 30,
    ],

    'traceroute' => [
        'action' => 'trace_route',
        'target' => 'an IP address or a domain name',
        'hint' => 'Usually no parameters: [].',
        'binary' => '/usr/sbin/traceroute',
        'timeout' => 120,
    ],

];
