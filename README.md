<p align="center">
  <img src="./assets/banner.svg" alt="kaged — Fail-Closed Isolated Command Runner" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Sysruna/kaged/actions/workflows/ci.yml"><img src="https://github.com/Sysruna/kaged/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Sysruna/kaged/releases/tag/v0.2.2"><img src="https://img.shields.io/badge/Release-v0.2.2-6366f1?style=flat-square" alt="Release v0.2.2" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-3b82f6?style=flat-square" alt="Apache-2.0" /></a>
  <a href="./llms.txt"><img src="https://img.shields.io/badge/AI%20Index-llms.txt-22d3ee?style=flat-square" alt="llms.txt" /></a>
  <a href="https://www.sysruna.com/oss/kaged"><img src="https://img.shields.io/badge/Portal-sysruna.com%2Foss%2Fkaged-0ea5e9?style=flat-square" alt="Portal" /></a>
</p>

# kaged

[Korean (`README.ko.md`)](./README.ko.md) · [Agent Spec (`llms.txt`)](./llms.txt) · [Full Context (`llms-full.txt`)](./llms-full.txt) · [Showcase](https://www.sysruna.com/oss/kaged)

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
## Sysruna Agent-Native Control Plane (31 Modular Repositories)

Every module in the **[Sysruna](https://github.com/Sysruna)** ecosystem is **100% standalone**, vendor-neutral, licensed under **Apache-2.0**, and shares **byte-pinned `v0.2.2` Draft 2020-12 JSON Schema contracts**, **RFC 9457 Problem Details**, and **stateless MCP `2026-07-28`**. Compose any subset independently or orchestrate **29 registered downstream services** behind [`Sysruna/ereon`](https://github.com/Sysruna/ereon) (`factscan` incubates Stage-1 inside `siftdex`).

- **Identity & Secrets**: [`ufq-id`](https://github.com/Sysruna/ufq-id) · [`safedok`](https://github.com/Sysruna/safedok) · [`sigpass`](https://github.com/Sysruna/sigpass)
- **Governance, Evaluation, Grants & Discovery**: [`rolemd`](https://github.com/Sysruna/rolemd) · [`vestmd`](https://github.com/Sysruna/vestmd) · [`agentapis`](https://github.com/Sysruna/agentapis) · [`toolskim`](https://github.com/Sysruna/toolskim) · [`gorigate`](https://github.com/Sysruna/gorigate) · [`spanproof`](https://github.com/Sysruna/spanproof) · [`seednow`](https://github.com/Sysruna/seednow) · [`factscan`](https://github.com/Sysruna/factscan)
- **Memory, Kinship & Routing**: [`memseal`](https://github.com/Sysruna/memseal) · [`wayve`](https://github.com/Sysruna/wayve) · [`fromfive`](https://github.com/Sysruna/fromfive) · [`folkdex`](https://github.com/Sysruna/folkdex)
- **Execution, Browser, Voice, KVM, Spatial & Alerts**: [`kaged`](https://github.com/Sysruna/kaged) · [`leowser`](https://github.com/Sysruna/leowser) · [`clearsip`](https://github.com/Sysruna/clearsip) · [`knokup`](https://github.com/Sysruna/knokup) · [`brefin`](https://github.com/Sysruna/brefin) · [`cellvane`](https://github.com/Sysruna/cellvane) · [`siftdex`](https://github.com/Sysruna/siftdex) · [`keyhelm`](https://github.com/Sysruna/keyhelm) · [`tiltmo`](https://github.com/Sysruna/tiltmo)
- **Orchestration, Stage, Intents, Intake & Settlement**: [`ereon`](https://github.com/Sysruna/ereon) · [`syncdok`](https://github.com/Sysruna/syncdok) · [`relaypad`](https://github.com/Sysruna/relaypad) · [`vroker`](https://github.com/Sysruna/vroker) · [`mimeroom`](https://github.com/Sysruna/mimeroom) · [`podtap`](https://github.com/Sysruna/podtap) · [`askbay`](https://github.com/Sysruna/askbay)

Indexes: [Portal (`www.sysruna.com/oss`)](https://www.sysruna.com/oss) · [Org Profile](https://github.com/Sysruna) · [OSS Benchmarks](https://github.com/Sysruna/.github/blob/main/docs/OSS_BENCHMARKS.md) · [`llms.txt`](https://www.sysruna.com/llms.txt) · [`llms-full.txt`](https://www.sysruna.com/llms-full.txt)
<!-- /sysruna-ecosystem-v022 -->
