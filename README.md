# kaged

> **Minimal, fail-closed isolated command & code execution runner for AI agents** — `argv` guardrails, resource/fork limits (`EAGAIN` protection), and secret-scrubbed execution receipts.

[![CI](https://github.com/Sysruna/kaged/actions/workflows/ci.yml/badge.svg)](https://github.com/Sysruna/kaged/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

## Why `kaged`?

- **Boundary with [`Sysruna/vestmd`](https://github.com/Sysruna/vestmd)**: `vestmd` decides *"is this agent allowed to run this?"* (gatekeeper); `kaged` actually executes the approved command inside an isolated chamber (runner).
- **Fail-closed `argv` guards (zero shell invocation)**: blocks `sort --compress-program`, `find -fls`/`-exec`, `rg --pre`, `sed -i`/`{s///e}`, `awk -i inplace`/`system()`, `uniq` output writes, path traversal, globs, and `/etc`·`/proc`·`/sys` reads.
- **Resource & fork-bomb protection**: wall-clock timeout with process-group kill, `RLIMIT_CPU`/`RLIMIT_NPROC`/`RLIMIT_AS` caps, Docker `pids_limit`/`mem_limit`/`cap_drop: ALL`, and graceful `EAGAIN` handling.
- **Secret-scrubbed receipts**: injects optional secrets strictly in memory and returns structured receipts (`receiptId`, `exitCode`, `stdout`, `stderr`, `durationMs`, `timedOut`, `truncated`, `redacted`, `guardDecision`).
- **EreOn-ready**: `/.well-known/sysruna-service.json` manifest, MCP stdio server, `RFC 9457` errors, and optional `X-UFQ-ID`/`X-UFQ-Session` verification.

## Quickstart & Tests

```bash
python3 -m py_compile kaged/*.py tests/*.py
python3 -m unittest discover -s tests -v
kaged serve --host 127.0.0.1 --port 8792
```

## License

Licensed under the [Apache License 2.0](LICENSE).
