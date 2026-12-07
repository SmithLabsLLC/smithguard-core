# SmithGuard Agent Summaries

SmithGuard Agent Summaries returns a compact, bounded, service-issued advisory
report for one exact public package version or immutable container digest across
all 17 canonical SmithGuard ecosystems. It speaks standard Streamable HTTP MCP
and HTTPS JSON, with setup options documented for T3 Code, Claude Code, Claude
Desktop/Web, Antigravity, OpenAI Codex, ChatGPT (Remote MCP Connector or Custom
GPT Action), Cursor, Windsurf, Cline, Zed, Gemini CLI and browser-based agent
tools. Setup options are not a claim that every client version has been live
tested; dated client checks are recorded separately. It does not perform client
cryptographic signature verification or decide whether software may be
installed.

## Public surface

- **REST endpoint:** `POST https://api.smithguard.io/v1/artifacts/assessment-summary`
  (plus `OPTIONS` CORS preflight for browser/webview clients).
- **Summary-only hosted MCP:** `POST https://api.smithguard.io/mcp/summaries`
  (plus `OPTIONS` CORS preflight), exposing only `assess_public_artifact_summary`
  with `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`,
  `openWorldHint: true`, and `securitySchemes: [{"type": "noauth"}]`.
- **Compact standalone OpenAPI 3.1 schema:** `GET https://api.smithguard.io/v1/openapi-summary.json`
  (with `OPTIONS` CORS preflight, tailored for ChatGPT Custom GPT Actions and
  lightweight HTTP tools).
- **Original full surface preserved:** `/mcp` (8 tools) and `/v1/artifacts/assess`
  keep their exact existing tool catalog and signed JSON response contracts;
  `/mcp` also adds the owner-approved credential-free browser/webview CORS
  policy described below, while `GET /v1/artifacts/assess` remains
  `https://smithguard.io`-only.

Both summary entry points invoke the same controlled in-process assessment
engine as `/v1/artifacts/assess`, sharing its network quota, cache,
single-flight lock, capacity bounds, deadline, cancellation and cleanup. They
never invoke a separate engine or fall back to a full raw response.

## Supported ecosystems and exact coordinates

All 17 canonical ecosystems from `src/smithguard/ecosystems.py` are supported:

- **15 package, action and extension ecosystems:** `npm`, `pypi`, `go`, `rust`,
  `maven`, `nuget`, `rubygems`, `composer`, `pub`, `erlang`, `swift`,
  `github-actions`, `vscode`, `open-vsx`, `git`.
  - Supply `ecosystem`, `name`, and one exact published `version` (no `digest`).
  - `registry_host` is optional and defaults to the ecosystem's canonical public
    registry.
- **2 container ecosystems:** `oci`, `docker`.
  - Require `ecosystem`, `registry_host` (`docker.io`, `ghcr.io`,
    `public.ecr.aws`, or `quay.io`), `name`, and an immutable `sha256:<64-hex>`
    `digest`. An optional `version` must be an exact `X.Y.Z` release tag.

Unsupported ecosystems, private registries, extra fields, ranges and moving tags
(such as `latest`) are rejected with a closed, content-free error envelope. A
public name is a caller assertion, not proof of local provenance.

## Browser CORS and origin policy

Because `/mcp`, `/mcp/summaries`, `/v1/artifacts/assessment-summary` and
`/v1/openapi-summary.json` are anonymous, read-only, cookie-free and
credential-free, they emit static `Access-Control-Allow-Origin: *` (never
`Access-Control-Allow-Credentials`, never echoing untrusted caller headers) and
handle `OPTIONS` preflight requests (`204 No Content`, `Cache-Control: no-store`).
Requests carrying an `Origin` header must still pass strict RFC 6454 validation:
valid `https://<host>[:port]` origins and local loopback `http://localhost`,
`http://127.0.0.1` and `http://[::1]` origins are allowed; `"null"`, path- or
userinfo-bearing URLs, and non-loopback `http://` origins are rejected with HTTP
`403` and zero value logging.

## Projection, schema and evidence guarantees

- **Closed contracts:** `PublicArtifactSummaryRequest`, `PublicArtifactSummary`
  and `PublicArtifactSummaryError`. Summary and projection versions are `1.0.0`,
  or `1.1.0` when OpenSSF Malicious Packages, Go Vulnerability Database, or
  RustSec Advisory Database source attribution is included, consuming assessment
  `2.4.0` or `2.5.0`. Unknown underlying schemas, mismatched artifact identities,
  and missing required Go/RustSec/OpenSSF credit fail closed.
- **REST/MCP parity:** Both MCP representations (`content[0].text` and
  `structuredContent`) carry the exact same derived document without the
  full-tool `data/source_url` wrapper.
- **Errors:** Content-free closed summary errors on application failures (`400`,
  `403`, `409`, `413`, `415`, `429`, `500`, `503`). Origin proxy `413`, `429`,
  `503` and `405` may return `ErrorResponse`; summary MCP responses accept only
  the closed summary error schema.
- **Evidence preservation:** Reports preserve `result`, original assessment
  revision and timestamps, exact caller coordinate, coverage, registry state,
  reason codes and source freshness. A source with `historical_unresolved`,
  unresolved source lanes, or missing `source_state_status` cannot supply
  current fix advice: its fix/range arrays are omitted, omissions are counted,
  and `check_state` becomes `partial`.
- **Canonical citations:** Citations are allowlisted strictly to canonical
  record pages: global GitHub advisories (`github.com/advisories/GHSA-...`),
  repository-scoped GitHub security advisories, OSV (`osv.dev/vulnerability/...`),
  NVD (`nvd.nist.gov/vuln/detail/CVE-...`), CVE (`www.cve.org/CVERecord?id=CVE-...`),
  Go Vulnerability Database (`pkg.go.dev/vuln/GO-...`, `vuln.go.dev/ID/GO-....json`),
  and RustSec (`github.com/RustSec/advisory-db/blob/<commit>/(crates|rust)/RUSTSEC-....json`
  and `rustsec.org/advisories/RUSTSEC-....html`). All other URLs, raw assessment
  locators, titles and source prose are excluded.
- **Byte bounds:** At most 8 incidents, 4 source reports per incident, 8 fix and
  8 range-bound records per source, and 4 citations per incident. Whole
  incidents drop from the tail if needed to fit within 32,768 canonical JSON
  bytes (81,920 wire bytes for MCP). Truncation never turns `affected` or
  `unknown` into `not_affected`.
- **Clocks & assurance:** `valid_until` is at most original `updated_at + 5 min`,
  shortened to the matching Go or RustSec snapshot's 30-hour freshness deadline
  or an active preliminary warning's `expires_at` when either expires sooner
  (even though the compact summary omits preliminary warnings and reports their
  count in `omissions.preliminary_warnings`). `report_origin: hosted_projection`,
  `client_signature_verified: false` and `action_authorized: false` are
  mandatory. `Cache-Control: no-store` does not erase model-provider or agent
  conversation history.

### OpenSSF record attribution

Each displayed OpenSSF record in a `1.1.0` summary includes the credit **OpenSSF
Malicious Packages**, the `Apache-2.0` license identifier, and the pinned
upstream commit record URL. When a display limit would drop a required OpenSSF
record, the endpoint returns a bounded `summary_limit_exceeded` error rather
than stripping required credit.

## Skill package and verification

- **Instruction-only skill:** `skills/assess-public-artifact-summary/`
  (Version 0.3.1: `SKILL.md`, `LICENSE.txt`, and `references/install.md`), mirrored
  in `SmithLabsLLC/smithguard-core`.
- **Protocol verifier:**
  `python tools/verify_hosted_mcp.py --summary --require-evidence-card --output /absolute/new/local/operation`
  checks the summary-only MCP catalog, closed schemas, CORS/identity/clock
  invariants, unsigned assurance, and REST/MCP parity.
- **Historical note (November 7, 2026 UTC):** An earlier T3-only 88-case model
  qualification experiment (`docs/history/20261106-t3-integration-proposal-unsent.md`)
  recorded NO-GO / UNQUALIFIED after four early Claude attempts and was retired
  when SmithGuard broadened this surface to all MCP/HTTP coding harnesses. Each
  harness requires its own dated live smoke verification rather than inferring
  support across untested clients.
