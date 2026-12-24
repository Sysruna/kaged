# kaged

> **Minimal, fail-closed isolated command & code execution runner for AI agents** — `argv` guardrails, `gVisor (runsc)` isolation profile, resource/fork limits (`EAGAIN` protection), and `v0.2.2` RFC 8785 JCS execution receipts.

[![CI](https://github.com/Sysruna/kaged/actions/workflows/ci.yml/badge.svg)](https://github.com/Sysruna/kaged/actions/workflows/ci.yml)
[![Contracts](https://github.com/Sysruna/kaged/actions/workflows/contracts.yml/badge.svg)](https://github.com/Sysruna/kaged/actions/workflows/contracts.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

## Why `kaged`?

- **Boundary with [`Sysruna/vestmd`](https://github.com/Sysruna/vestmd)**: `vestmd` decides *"is this agent allowed to run this?"* (OpenID AuthZEN 1.0 gatekeeper); `kaged` executes the approved command inside an isolated chamber (runner).
- **Fail-closed `argv` guards (zero shell invocation)**: blocks `sort --compress-program`, `find -fls`/`-exec`, `rg --pre`, `sed -i`/`{s///e}`, `awk -i inplace`/`system()`, `uniq` output writes, path traversal, globs, and `/etc`·`/proc`·`/sys` reads.
- **Hardened Sandbox Profile**: ships `runtime: runsc` (gVisor user-space kernel) and `network_mode: none` defaults in `docker-compose.example.yml`, plus wall-clock timeout with process-group kill, `RLIMIT_CPU`/`RLIMIT_NPROC`/`RLIMIT_AS` caps, `cap_drop: ALL`, and graceful `EAGAIN` handling.
- **Verifiable `v0.2.2` Execution Receipts**: scrubs secrets in memory and emits append-only hash-chained `receipt.schema.json` envelopes (`receipt_version: "0.2.2"`, `receipt_type: "execution"`, RFC 8785 JCS `payload_digest`, `prev_receipt_digest`, `trace_id`/`span_id`, zero PII/secrets) queryable via `GET /v1/receipts/<receipt_id>`.
- **Agent-Native Discovery (`v0.2.2`)**: stateless **MCP `2026-07-28`** (`POST /mcp` `server/discover` + stdio), `GET /.well-known/oauth-protected-resource` (RFC 9728), `GET /.well-known/sysruna-service.json`, and `v0.2.2` `problem.schema.json` (`retryable`, `trace_id`).

## Quickstart & Verification

```bash
python3 -m py_compile kaged/*.py tests/*.py
python3 -m unittest discover -s tests -v
python3 tools/verify_contracts.py
kaged serve --host 127.0.0.1 --port 8792
```

## License

Licensed under the [Apache License 2.0](LICENSE).

<!-- sysruna-ecosystem-v022 -->
## Sysruna Agent-Native Control Plane (`v0.2.2`)

This repository is part of the modular, standalone-first **[Sysruna](https://github.com/Sysruna)** ecosystem (`Apache-2.0`, byte-pinned `v0.2.2` Draft 2020-12 JSON Schema contracts, stateless MCP `2026-07-28`):

- **Identity & Secrets**: [`ufq-id`](https://github.com/Sysruna/ufq-id) · [`safedok`](https://github.com/Sysruna/safedok) · [`sigpass`](https://github.com/Sysruna/sigpass)
- **Governance & Discovery**: [`rolemd`](https://github.com/Sysruna/rolemd) · [`vestmd`](https://github.com/Sysruna/vestmd) · [`agentapis`](https://github.com/Sysruna/agentapis) · [`toolskim`](https://github.com/Sysruna/toolskim)
- **Memory & Routing**: [`memseal`](https://github.com/Sysruna/memseal) · [`wayve`](https://github.com/Sysruna/wayve) · [`fromfive`](https://github.com/Sysruna/fromfive)
- **Execution, Browser, Voice & HITL**: [`kaged`](https://github.com/Sysruna/kaged) · [`leowser`](https://github.com/Sysruna/leowser) · [`clearsip`](https://github.com/Sysruna/clearsip) · [`knokup`](https://github.com/Sysruna/knokup)
- **Orchestration & Settlement**: [`ereon`](https://github.com/Sysruna/ereon) · [`syncdok`](https://github.com/Sysruna/syncdok) · [`relaypad`](https://github.com/Sysruna/relaypad) · [`vroker`](https://github.com/Sysruna/vroker)

---

Homepage: https://www.sysruna.com
