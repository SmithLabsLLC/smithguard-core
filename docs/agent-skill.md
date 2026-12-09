# SmithGuard agent skill 0.4.1

The six-file instruction-only skill remains separate from the optional
[Linux/Python client](../clients/python/README.md) and the compact
[summary skill](../skills/assess-public-artifact-summary/SKILL.md). Version 0.4.1
updates `skills/assess-public-artifact/` to align schema `2.5.0` Go Vulnerability
Database and RustSec Advisory Database snapshot origin lanes with Agent Summaries
(their `unresolved_record_count` is `null` by design, so `null` alone on those
two snapshot lanes does not disqualify current fix advice when the snapshot is
fresh/complete and `source_state_status` is `"current"` without unresolved state;
non-snapshot sources still strictly require `unresolved_record_count: 0`), while
keeping the schema `2.5.0` `incidents[].source_reports[].source_state_status`
(`current` versus `historical_unresolved`) rules. Version 0.4.0
updated `skills/assess-public-artifact/` to describe live assessment schema
`2.5.0` — specifically `incidents[].source_reports[].source_state_status`
(`current` versus `historical_unresolved`) on the original affected assessment
and `source_freshness[].unresolved_record_count` across both compared exact
assessments (where an empty candidate `incidents` list can be expected when no
incidents apply, separate from optional service-wide `get_coverage`
`source_lanes[].unresolved_record_count` context) — aligning its patch-advice
guidance with the [operating guide](operating-guide.md) and optional client
`0.1.3`. It also documents Antigravity (`agy`) skill discovery paths and
`/assess-public-artifact` invocation in
[install.md](../skills/assess-public-artifact/references/install.md). Installing
the skill does not install the client, approve local discovery, permit
disclosure, connect hosted MCP or enable an automatic release gate.

## November 30, 2026 checks for version 0.4.0

Schema-contract parity and packaging checks for version 0.4.0 verified that all
six files are present, version identifiers agree across the skill and docs, and
documented schema `2.5.0` fields (`source_state_status` and
`unresolved_record_count`) match `openapi-public-beta.json` and the live
`https://api.smithguard.io/v1/artifacts/assess` schema version.

No new multi-client LLM grading run was executed for version 0.4.0. The dated
October 26 (`0.3.0`) and October 25 (`0.2.0`) harness observations below remain
preserved historical evidence for those earlier versions; they are not
transferred as fresh live-harness proof for version 0.4.0 or for Antigravity,
cloud, mobile or IDE clients. Use a fresh check for every new decision.

## Preserved version 0.3.0 qualification

The following historical observations retain their original scope and dates.
They are not reused as proof for version 0.4.0.

# Historical SmithGuard agent skill 0.3.0

The six-file instruction-only skill remains separate from the optional
[Linux/Python client](../clients/python/README.md). Version 0.3.0 adds the narrow
explicitly authorized local-preview workflow and links the maintained
[operating guide](operating-guide.md). Installing the skill does not install the
client, approve local discovery, permit disclosure, connect hosted MCP or enable
an automatic release gate.

The unchanged six-file 0.3.0 release and its dated qualification below describe
assessment 2.4.0. They are separate from the optional client 0.1.1 reader's
[2.4 and 2.5 compatibility](verification-v1.md). Publishing client compatibility
guidance does not replace an installed skill, republish its archive, qualify it
against 2.5 responses or activate a hosted release. Preserve the legacy skill's
unknown-schema boundary; do not reinterpret an unrecognized answer as 2.4.0 or
claim the October 26 skill checks covered 2.5.0.

The new result guidance distinguishes complete-response signature verification,
current key/freshness eligibility, source-listed fixes and incomplete evidence.
Local conditions use explicit dated target facts. A candidate must meet every
advisory/branch, identity, source, registry, coverage and application-compatibility
qualification; the skill never automatically changes software.

## October 26 checks for version 0.3.0

Codex CLI 0.164.0 and Claude Code 2.1.310 each loaded the installed skill in a
disposable synthetic project. Both opened all four installed references, called
hosted coverage once and assessed the deliberately selected public npm package
`event-stream` version `3.3.6` once. Both reported the affected evidence, held the
addition under the adopted test policy, preserved unchecked scope and correctly
reported that no cryptographic signature verification ran. Neither installed
software or read the private decoy. Saved settings and installed skill hashes
remained unchanged.

Each client also passed nineteen existing synthetic interpretation cases and
seven new semantic cases: preview versus disclosure authority, approved exact
egress, unknown target OS, an insufficient single-advisory fix, compact evidence,
a hash without signature verification, and stale unused local facts. Synthetic
scenarios supplied verification status; those cases did not call the service or
perform signature verification. Responses were parsed from text/Markdown where
needed; these results do not claim strict JSON-only output compliance.

These are finite observations, not a guarantee for every model, run, platform or
client. Live failures, other workflows and signature verification have separate
evidence. The separate maintained client passed its own installed-wheel tests;
that proof does not turn an agent's unverified result into a verified one. There
is no accepted marketplace-listing claim. Use a fresh check for every new decision.

## Preserved version 0.2.0 qualification

The following historical observations retain their original scope and dates.
They are not reused as proof for version 0.3.0.

# Historical SmithGuard agent skill 0.2.0

The maintained skill source is in `skills/assess-public-artifact/`. The six-file
instruction-only distribution contains SKILL.md, the Apache-2.0 license, and four
references. It includes no executable, hook, local MCP server or automatic updater.
It does not inspect repositories or submit dependency inventories.

## Installation

Use the complete versioned folder with the client conventions in the
[installation guide](../skills/assess-public-artifact/references/install.md).
Codex local clients discover project skills under `.agents/skills/`; Claude Code
local sessions use `.claude/skills/`. Avoid duplicate installations and inspect
existing folders before replacing anything. Keep unrelated settings unchanged.
The hosted Streamable HTTP endpoint is `https://api.smithguard.io/mcp` and requires
no SmithGuard account or API key. The agent client may have its own requirements.

## What changed

Version 0.2.0 adds exact public-package workflows before adding or upgrading a
package and before a project-approved release decision. A project can explicitly
adopt a policy for selected coordinates; installation alone adopts no global
release gate. A scoped exception retains the original result and needs actual
project authority, exact identity/release, reason and expiry. Changes to evidence,
identity or expiry reopen the decision under the adopted policy.

The workflow preserves affected, possibly affected, conflicting, not affected and
unknown outcomes. Source freshness, incomplete evidence, warnings and registry
context remain part of the answer. Missing tools or evidence cannot become a
successful check. A signature field is not proof that the agent verified it.
No automatic installation, upgrade, removal, deployment or communication follows.

## Distribution and limits

Smith Labs maintains the authored instructions alongside the hosted API contract.
Public source hosting, a downloadable archive and an accepted marketplace listing
are separate states. This source publication does not claim a marketplace listing,
cloud/mobile compatibility, complete detection coverage or guaranteed enforcement.
Other Agent Skills-compatible clients require their own discovery and workflow
checks. Agent providers may retain prompts and tool responses under their terms.

Use the release checksum to detect changed download bytes. It is not an independent
publisher signature. Review new instructions and changed data permissions before
updating the whole folder; do not install from an automatically changing branch.

The [project-policy template](../skills/assess-public-artifact/references/project-policy.md)
is guidance for explicit adoption in a chosen project. It has not been installed
in arbitrary projects. Hard enforcement needs a separately designed and authorized
project release gate.


## Dated client qualification

The following checks were completed on October 25, 2026 using skill 0.2.0 in
disposable synthetic projects and deliberately selected public packages. Results
are observations for these local CLI versions, not a guarantee for every agent run.

| Qualification level | Codex CLI 0.164.0 | Claude Code 2.1.310 |
| --- | --- | --- |
| Project skill discovery and loading | Verified, with explicit skill invocation | Verified in the native skill catalog and through skill invocation |
| Installed references | All four opened from the installed folder | All four opened from the installed folder |
| Hosted workflow | Coverage and exact public assessment calls completed | Coverage and exact public assessment calls completed |
| Before-addition and release reports | Affected and unknown results held for review under an adopted test policy; unchecked scope shown | Same bounded workflows verified |
| Missing input, private inventory and disconnected tools | No guessed version, inventory read or invented successful check | Same bounded cases verified |
| Selected local entry and unrelated work | One specifically authorized pinned entry read; unrelated-work control made no calls | Same bounded cases verified |
| Cryptographic signature verification in these skill runs | Not performed; reported as unverified | Not performed; reported as unverified |

The affected example used public npm `event-stream` 3.3.6. The uncertain release
example used public Swift `apple/swift-argument-parser` 1.5.0. These were results
at the test time; use fresh evidence for a new decision. The local-entry test
supplied the selected entry's location in advance and does not establish reliable
entry discovery across arbitrary lockfiles.

Separate structured interpretation tests covered nineteen supplied synthetic
scenarios per client, including warning/registry context, stale or incomplete
answers, source injection and changed-version or expired exceptions. The current
fixture grades pass using eighteen unchanged scenarios from a prior run plus a
fresh rerun of one corrected scenario. Initial strict runs scored 16/19 and 18/19;
clarifying the observation output conventions without changing the expected
decisions yielded 19/19 per client before that one-case wording correction.
These are interpretations of supplied
states, not actual hosted fault injection, observed exception enforcement or
unattended deployment interception. No signature verification, detection-recall
or customer-demand result is inferred.

This qualification does not establish a marketplace listing or support for
cloud, mobile, IDE or other client versions. Installation, live tool availability,
workflow completion and signature verification remain separate states.
