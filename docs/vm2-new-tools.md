# New tools for the Scope Enforcer (VM 2) — hand-over

ShellSeek (VM 1) knows these 8 command-line tools since 2026-12-08. VM 2 does not: until its ceiling and a profile list
them, every request for them is DENY (`TOOL_NOT_ALLOWED`). That is the intended fail-closed behaviour. The policy belongs to
the owner of VM 2; everything in the "proposal" column is a suggestion, not a decision.

Left out on purpose: arp-scan, netdiscover and masscan (they need root; the app never runs as root), dirb and ffuf (the
target is not the last argument), rustscan (not an apt package), and anything that exploits (metasploit, sqlmap, hydra).

The request shape is `[binary, ...parameters, target]`, so the target is always the LAST argument. Where a tool takes the
target as the value of an option, that option is the last item of `parameters`.

| Tool | Action (must match the policy) | Target kind | Parameters the LLM sends | apt package | Proposal |
|---|---|---|---|---|---|
| whatweb | `web_fingerprint` | domain, IP or URL | `[]` | whatweb | ALLOW with no flags; `-a` 1 ALLOW, 3 WARNING, 4 DENY |
| wafw00f | `web_fingerprint` | URL | `[]` | wafw00f | ALLOW with no flags |
| theharvester | `osint_harvest` | domain | `["-b","<source>","-d"]` | theharvester | ALLOW for a fixed list of public sources; contacts third parties, so domains in scope only |
| dnsrecon | `dns_enum` | domain | `["-d"]` | dnsrecon | ALLOW `-d`; DENY zone brute force (`-D`, `-t brt`) and `-t zonewalk` |
| amass | `subdomain_enum` | domain | `["enum","-passive","-d"]` | amass | ALLOW only with `-passive`; DENY `-active`, `-brute` |
| subfinder | `subdomain_enum` | domain | `["-d"]` | subfinder | ALLOW `-d`; DENY `-all`, `-recursive` |
| nikto | `web_scan` | host, IP or URL | `["-h"]` | nikto | WARNING at least (active, noisy); DENY `-Tuning` attack classes, `-useproxy` |
| gobuster | `dir_enum` | URL | `["dir","-w","/usr/share/wordlists/dirb/common.txt","-u"]` | gobuster | WARNING at least; fixed wordlist only; DENY other modes (`dns`, `vhost`, `fuzz`) and `-t` above a limit |

Target types: the ceiling only lets a tool take the target types it lists, so the web tools need `url` (or `domain`/`ip`)
in `target_types`. `nmap` is not touched.

Order of work on VM 2 (manual procedure, as for every policy change):
1. Add the tools to the ceiling (`ceiling.json`, root) with their target types and flag limits.
2. Write a profile file with the tools in `runtime.actions` and verified flags; check it with `POST /admin/v1/policies/validate`
   (the Profiles › Upload page, "Check only") before storing it.
3. Upload as an inactive version, dry-run the commands above on it, then activate.

On VM 1: install the packages from the Profiles page ("Install missing tools") after adding the sudoers lines printed by
`php artisan shellseek:tool-sudoers`, then check each binary with `command -v <tool>`. All 8 binaries were checked on VM 1 on 2026-12-08 and sit at the
catalog paths (`/usr/bin/<tool>`; theHarvester is `/usr/bin/theHarvester`).
