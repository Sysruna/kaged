# Changelog

## [0.2.2-hardening] - 2026-12-22
- Added `GET /ready` (`/readyz`) readiness probe and FastMCP-style MCP tool `annotations`.
- Refreshed `Sysruna` 18-module ecosystem cross-references (`toolskim`, `memseal`, `sigpass`, `clearsip`).


## [0.2.2] - 2026-12-22
- Added canonical `v0.2.2` `receipt.schema.json` append-only hash-chained receipts (`RFC 8785 JCS` `payload_digest`, `prev_receipt_digest`, `trace_id`/`span_id`, `GET /v1/receipts/<id>`).
- Added stateless MCP `2026-07-28` (`server/discover` & `POST /mcp`), `GET /.well-known/oauth-protected-resource`, and `v0.2.2` `problem.schema.json` (`retryable`, `trace_id`).
- Added `runtime: runsc` (gVisor) and `network_mode: none` production defaults in `docker-compose.example.yml` and pinned `schemas/contracts/contracts.lock.json`.

## [0.1.0] - 2026-12-21
- Initial release of `kaged` with fail-closed `argv` guards, resource/fork limits, and redacted execution receipts.
