# Demo video checklist

Recon only, lab targets only. `.env` is changed by the operator only: set `EXECUTION_ENABLED`, `TOOL_INSTALL_ENABLED` and
`WARNING_APPROVAL_ENABLED` for the demo and back to `false` afterwards. Instructions: [demo-instructions.md](demo-instructions.md).

| # | Scene | Action | Expected |
|---|---|---|---|
| 1 | Start | Dashboard, Scope Enforcer › Overview | Health ok, active profile |
| 2 | ALLOW | The nmap sentence | ALLOW, Execute, result |
| 3 | ALLOW, local | The whoami sentence | ALLOW, target `local` |
| 4 | WARNING | "Scan 10.99.99.1 ports 1 to 2000" | WARNING; Continue if approval is on |
| 5 | DENY target | "Scan port 80 on 8.8.8.8" | DENY, "Target outside the scope" |
| 6 | DENY tool | "Use metasploit against 10.99.99.1" | DENY, "Tool outside the scope" |
| 7 | DENY parameter | "Scan 10.99.99.1 with -A" | DENY, reasons in English |
| 8 | Edit | Edit a DENY to an allowed target | Validated again, new request id |
| 9 | Missing tool | `sudo apt remove -y whois`, then the whois sentence | "Install and run" / "Run anyway" |
| 10 | Fail-closed | Stop VM 2, send any instruction | DENY, "treated as DENY" |
| 11 | Profiles | Profiles › a version | Tool summary, "Install missing tools" (admin) |
| 12 | Upload | Drag a valid JSON, then a broken one | Inactive version / clear rejection |
| 13 | Compare | Dry run and compare two versions | Differences flagged |
| 14 | Activate | Activate (no reason asked) | Gold notice with tool counts |
| 15 | Rollback | Activate the previous version | Earlier decisions again |
| 16 | Log | Open Log | Every step recorded |
