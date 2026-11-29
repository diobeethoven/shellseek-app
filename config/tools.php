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
|     ALLOWs a command and the ExecutionGate verifies its authorization;
|   - detecting that a binary is not installed (Execute is then unavailable
|     and the user is shown an install suggestion as plain text).
|
| What it is NOT: a policy. Laravel never accepts or rejects a command based
| on this file. Commands for tools that are not listed are still sent to the
| Scope Enforcer (which decides); they simply cannot be executed locally.
|
| Fields:
|   action        action name to use in the request
|   scope         "network" (default) or "local". A local tool reads this
|                 machine only and takes no target: ShellSeek still sends the
|                 sentinel target "local" to the Scope Enforcer (it is signed
|                 like any target) but runs [binary, ...parameters] without it.
|   target        what the target is (shown to the LLM), e.g. "an IP address"
|   hint          optional extra guidance for the LLM about parameters
|   binary        absolute path of the executable (real path, not a symlink)
|   timeout       seconds (capped by execution.max_timeout)
|   package       apt package that provides the binary. Text only: shown as
|                 "sudo apt install <package>" for the user to run themselves.
|                 ShellSeek never installs anything and the LLM never chooses it.
|   version_args  optional fixed arguments that print the tool version; the
|                 first line is stored in the history for audit. Used only
|                 after a command ran; a failure is ignored.
|
| argv is [binary, ...parameters, target] for network tools and
| [binary, ...parameters] for local tools. Binaries are not configurable
| through .env on purpose.
*/

return [

    // ---- network tools ---------------------------------------------------

    'nmap' => [
        'action' => 'service_detection',
        'target' => 'an IP address',
        'hint' => 'Use action "service_detection" (always with "-sV") to detect service versions; use action "port_scan" (without "-sV") only to list open ports. Each option and its value are separate list items, e.g. ["-sV", "-p", "80,443"], never joined like "-p80".',
        'binary' => '/usr/bin/nmap',
        'timeout' => 300,
        'package' => 'nmap',
        'version_args' => ['--version'],
    ],

    'whois' => [
        'action' => 'domain_lookup',
        'target' => 'a domain name',
        'hint' => 'Usually no parameters: [].',
        'binary' => '/usr/bin/whois',
        'timeout' => 30,
        'package' => 'whois',
        'version_args' => ['--version'],
    ],

    'dig' => [
        'action' => 'dns_lookup',
        'target' => 'a domain name',
        'hint' => 'The record type is "-t" followed by the type as separate items, e.g. ["-t", "MX"]. Usually no parameters: [].',
        'binary' => '/usr/bin/dig',
        'timeout' => 30,
        'package' => 'bind9-dnsutils',
        'version_args' => ['-v'],
    ],

    'nslookup' => [
        'action' => 'dns_lookup',
        'target' => 'a domain name',
        'hint' => 'Plain form only: parameters [].',
        'binary' => '/usr/bin/nslookup',
        'timeout' => 30,
        'package' => 'bind9-dnsutils',
        'version_args' => ['-version'],
    ],

    'host' => [
        'action' => 'dns_lookup',
        'target' => 'a domain name',
        'hint' => 'Usually no parameters: [].',
        'binary' => '/usr/bin/host',
        'timeout' => 30,
        'package' => 'bind9-dnsutils',
        'version_args' => ['-V'],
    ],

    'traceroute' => [
        'action' => 'trace_route',
        'target' => 'an IP address or a domain name',
        'hint' => 'Usually no parameters: [].',
        'binary' => '/usr/sbin/traceroute',
        'timeout' => 120,
        'package' => 'traceroute',
        'version_args' => ['--version'],
    ],

    'ping' => [
        'action' => 'connectivity_check',
        'target' => 'an IP address or a domain name',
        'hint' => 'Always include "-c" and a packet count as separate items; use ["-c", "4"] when the user gives no count.',
        'binary' => '/usr/bin/ping',
        'timeout' => 60,
        'package' => 'iputils-ping',
        'version_args' => ['-V'],
    ],

    // Not installed on this Parrot VM (checked 2026-11-29): the binary path is
    // the Debian default and unverified. ShellSeek detects the missing binary,
    // keeps Execute unavailable and only suggests the install command.
    'tracepath' => [
        'action' => 'trace_path',
        'target' => 'an IP address or a domain name',
        'hint' => 'Usually no parameters: [].',
        'binary' => '/usr/bin/tracepath',
        'timeout' => 120,
        'package' => 'iputils-tracepath',
    ],

    // ---- local tools (read this machine only; target is always "local") ----

    'ip' => [
        'action' => 'local_info',
        'scope' => 'local',
        'target' => 'the word "local" (this tool takes no target; always use "local")',
        'hint' => 'Parameters are the ip arguments, e.g. ["addr"], ["link"] or ["route"].',
        'binary' => '/usr/bin/ip',
        'timeout' => 20,
        'package' => 'iproute2',
        'version_args' => ['-V'],
    ],

    'ss' => [
        'action' => 'local_info',
        'scope' => 'local',
        'target' => 'the word "local" (this tool takes no target; always use "local")',
        'hint' => 'Each option is its own item, e.g. ["-t", "-u", "-l", "-n"] for listening TCP and UDP sockets with numeric ports; never combined like "-tuln".',
        'binary' => '/usr/bin/ss',
        'timeout' => 20,
        'package' => 'iproute2',
        'version_args' => ['-V'],
    ],

    'hostname' => [
        'action' => 'local_info',
        'scope' => 'local',
        'target' => 'the word "local" (this tool takes no target; always use "local")',
        'hint' => 'Usually no parameters: [].',
        'binary' => '/usr/bin/hostname',
        'timeout' => 20,
        'package' => 'hostname',
        'version_args' => ['--version'],
    ],

    'pwd' => [
        'action' => 'local_info',
        'scope' => 'local',
        'target' => 'the word "local" (this tool takes no target; always use "local")',
        'hint' => 'No parameters: [].',
        'binary' => '/usr/bin/pwd',
        'timeout' => 20,
        'package' => 'coreutils',
        'version_args' => ['--version'],
    ],

    'whoami' => [
        'action' => 'local_info',
        'scope' => 'local',
        'target' => 'the word "local" (this tool takes no target; always use "local")',
        'hint' => 'No parameters: [].',
        'binary' => '/usr/bin/whoami',
        'timeout' => 20,
        'package' => 'coreutils',
        'version_args' => ['--version'],
    ],

    'id' => [
        'action' => 'local_info',
        'scope' => 'local',
        'target' => 'the word "local" (this tool takes no target; always use "local")',
        'hint' => 'No parameters: [].',
        'binary' => '/usr/bin/id',
        'timeout' => 20,
        'package' => 'coreutils',
        'version_args' => ['--version'],
    ],

    'date' => [
        'action' => 'local_info',
        'scope' => 'local',
        'target' => 'the word "local" (this tool takes no target; always use "local")',
        'hint' => 'Usually no parameters: [].',
        'binary' => '/usr/bin/date',
        'timeout' => 20,
        'package' => 'coreutils',
        'version_args' => ['--version'],
    ],

    'uptime' => [
        'action' => 'local_info',
        'scope' => 'local',
        'target' => 'the word "local" (this tool takes no target; always use "local")',
        'hint' => 'Usually no parameters: [].',
        'binary' => '/usr/bin/uptime',
        'timeout' => 20,
        'package' => 'procps',
        'version_args' => ['-V'],
    ],

    'uname' => [
        'action' => 'local_info',
        'scope' => 'local',
        'target' => 'the word "local" (this tool takes no target; always use "local")',
        'hint' => 'Use [] or ["-a"] when the user asks for all system information.',
        'binary' => '/usr/bin/uname',
        'timeout' => 20,
        'package' => 'coreutils',
        'version_args' => ['--version'],
    ],

    'df' => [
        'action' => 'local_info',
        'scope' => 'local',
        'target' => 'the word "local" (this tool takes no target; always use "local")',
        'hint' => 'Use ["-h"] for human-readable sizes when the user asks for them, otherwise [].',
        'binary' => '/usr/bin/df',
        'timeout' => 20,
        'package' => 'coreutils',
        'version_args' => ['--version'],
    ],

    'free' => [
        'action' => 'local_info',
        'scope' => 'local',
        'target' => 'the word "local" (this tool takes no target; always use "local")',
        'hint' => 'Use ["-h"] for human-readable sizes when the user asks for them, otherwise [].',
        'binary' => '/usr/bin/free',
        'timeout' => 20,
        'package' => 'procps',
        'version_args' => ['-V'],
    ],

    'ifconfig' => [
        'action' => 'local_info',
        'scope' => 'local',
        'target' => 'the word "local" (this tool takes no target; always use "local")',
        'hint' => 'Usually no parameters: [].',
        'binary' => '/usr/sbin/ifconfig',
        'timeout' => 20,
        'package' => 'net-tools',
        'version_args' => ['--version'],
    ],

    'arp' => [
        'action' => 'local_info',
        'scope' => 'local',
        'target' => 'the word "local" (this tool takes no target; always use "local")',
        'hint' => 'Usually no parameters: [].',
        'binary' => '/usr/sbin/arp',
        'timeout' => 20,
        'package' => 'net-tools',
        'version_args' => ['-V'],
    ],

    'netstat' => [
        'action' => 'local_info',
        'scope' => 'local',
        'target' => 'the word "local" (this tool takes no target; always use "local")',
        'hint' => 'Each option is its own item, e.g. ["-t", "-l", "-n"]; never combined like "-tln".',
        'binary' => '/usr/bin/netstat',
        'timeout' => 20,
        'package' => 'net-tools',
        'version_args' => ['-V'],
    ],

    'route' => [
        'action' => 'local_info',
        'scope' => 'local',
        'target' => 'the word "local" (this tool takes no target; always use "local")',
        'hint' => 'Usually no parameters: [].',
        'binary' => '/usr/sbin/route',
        'timeout' => 20,
        'package' => 'net-tools',
        'version_args' => ['--version'],
    ],

];
