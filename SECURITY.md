# Security Policy — `kaged`

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Sysruna/kaged/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Sysruna/kaged)

Open a **private security advisory** on GitHub. Do not disclose vulnerabilities in public issues.

- Always runs commands with `shell=False` and fail-closed `argv` validation.
- Container defaults drop all Linux capabilities, enforce `pids_limit`, `mem_limit`, and `read_only: true`.
- Secret values injected in memory are redacted from `stdout` and `stderr` receipts.
