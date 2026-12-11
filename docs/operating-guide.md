# SmithGuard operating guide

Original workflow validation: October 26, 2026, with client 0.1.0. This revision
documents optional smithguard-client 0.1.4 and assessment schema 2.5.0
compatibility (live hosted service verified emitting 2.5.0 on November 30, 2026);
it does not renew that dated October 26 client 0.1.0 live validation. Package
checks, live client qualification and hosted release activation have separate
evidence.

Use the hosted service to assess an explicitly selected public package coordinate.
The optional client performs local orchestration; its assessment engine and
evidence database remain hosted.

## Start with identity and permission

An exact package request identifies ecosystem, registry host, normalized package
name and exact version. Use an immutable digest where the supported artifact
contract requires it. Never substitute a mutable image tag for a platform digest.
A name found in local metadata does not prove that installed files came from the
public registry. A public name can collide with private or altered software.

Only send coordinates the user has authorized for disclosure. Public availability
alone is not permission to reveal use. Never send source code, lockfiles, raw
inventories, paths, dependency relationships, private names, environment variables,
credentials or local facts. The service and its infrastructure see the requested
coordinates, network address and timing. The relationship between those requests
can itself be sensitive.

The Linux/Python adapter reads only explicitly selected real site-packages
folders. It does not search a home directory, import packages, run hooks or follow
symlinks. Supply the exact public-coordinate allowlist, read the local preview,
and approve its hash before network use. A changed scope or metadata requires a
new preview. Installation, active use and parent-application identity remain
separate facts. Read the [client instructions](../clients/python/README.md).

## Verify before interpreting

Use the maintained client verification module on the complete original response.
It rejects ambiguous JSON, unsupported formats, changed fields, wrong coordinates,
wrong key identity and invalid Ed25519 signatures. It does not verify a hand-picked
summary. Public REST and hosted MCP return the same assessment contract.

Client 0.1.4 is the current documented release. The clients 0.1.1 through 0.1.4
recognize assessment schemas 2.1.0 through 2.5.0 under the
[versioned verification contract](verification-v1.md). In 2.5, each
`incidents[].source_reports[]` entry must state `current` or
`historical_unresolved`, and each `source_freshness[]` row must include its
unresolved-record count. A null count remains unknown. Older supported
signatures still verify, but absent source-state fields cannot qualify current
patch advice. The live hosted service emits assessment schema 2.5.0; clients
predating 2.5.0 support (`0.1.0`) must be updated separately to verify and
interpret 2.5.0 responses.

- **Verified** means the signature matched the original response and expected key.
- **Invalid** means a check failed; do not use the response as trusted evidence.
- **Unchecked** means necessary verification was unavailable or unsupported; display
  that limit and do not silently promote it into a decision.

A current decision additionally requires a fresh response and fresh active-key
status. The client uses a five-minute window for both; it checks key HTTP Date/Age
and does not save a key cache to disk. A verification-only key can authenticate a
historical answer but cannot authorize a current decision. A revoked key is
rejected. Offline key bytes do not establish current revocation status. Fetching
a key from the same HTTPS service trusts that service; it is not independent
protection against compromise of both the key and answer.

Signatures authenticate what the service said. They do not establish source
truth, complete coverage, installed-file identity, exploitability or safety.
The product's browser checker presents evidence but does not itself verify
signatures. Use the maintained verifier for decisions that require that proof.

## Keep findings, conditions and fixes separate

An affected-version match is source evidence about a public version. Preserve it
when the environment is inactive or local exposure is unknown. Evaluate necessary
conditions only against explicit, dated target facts; never assume the target OS
is the scanner's OS. Missing, stale, malformed or prose-only conditions remain
uncertain. A condition that does not match does not erase the version finding.

The [source-fix evidence guide](assessment-evidence.md) separates source-listed
fixes from legacy inferred candidates. Check
source, affected branch, exact patch field state, provenance, corrected or withdrawn
records and evidence limits. An exclusive upper range boundary alone does not
prove a published fix. A null or absent patch field does not mean no fix exists.
A multi-branch list is not an instruction to install its greatest version.

Before describing an exact candidate as suitable for application testing, require
current verified original (`affected`) and candidate (`not_affected`) assessments
with matching returned `feed_revision` values (note that per-answer attribution
differences can keep `feed_revision` mismatched across fresh checks, causing the
client to withhold a recommendation), complete supported coverage, available registry
state, nonempty `source_freshness[]` with fresh/complete entries and
`unresolved_record_count: 0` on both 2.5.0 assessments, no unresolved warnings or
unknowns, `source_state_status: "current"` and explicit source fixes for every
matched issue and branch on the original assessment (an empty candidate
`incidents` list can qualify only when all of these other checks pass),
independently verified installed identity and reviewed application compatibility.
The client helper additionally compares only a newer, final (non-prerelease,
non-dev, non-local) PyPI version of the same package from the same registry and
returns no verified recommendation when any of these qualifications are absent.
Even its positive outcome is only candidate_for_application_testing; it never
chooses, downloads or installs an upgrade. Removal and vendor repair can be more
appropriate than a version change for malicious or supplier-managed software.

Unknown or no matching advisory is not a clean bill of health. Keep request
failure, unsupported identity, no match, stale source, partial history, truncated
output and unavailable context visible as distinct limits.

## Run within finite limits

The hosted baseline is 100,000 distinct successful coordinates per network address
per UTC day, 100 cache-miss attempts per ten seconds, origin ten requests per second
with burst twenty, and a recommendation of at most four concurrent requests.
The API deadline is ten seconds and the hosted MCP deadline is twelve seconds.
Shared addresses share quotas; these are ceilings, not throughput promises.

The initial client is more conservative: serial reads, at least 0.3 seconds between
request starts, a default five-minute overall budget (1–3,600 seconds configurable),
a ten-second request deadline, bounded response bodies and at most one delayed
retry for eligible temporary network failures or HTTP 502/503/504. A valid
Retry-After is respected with jitter and only when the delay fits the remaining
budget. HTTP 429 stops the run; do not evade the limit by changing addresses or
starting parallel copies. Other HTTP failures and hosted-MCP error results are
not successful empty assessments. Invalid inputs require correction, not retries.
Cancellation stops further coordinates; an in-flight connection/header wait can
last up to the request deadline. Remaining entries are explicitly not_run.

Deduplicate exact coordinates while retaining every installation and relationship.
Current assessment responses are Cache-Control: no-store. Keep original signed
bodies in memory only. The client saves derived private reports and minimal
progress references; resume rechecks every approved coordinate and never treats
an earlier saved conclusion as current evidence. Resume also requires the same
preview approval, tool version and disclosure policy; upgrading `smithguard-client`
mid-run (for example, from 0.1.2 to 0.1.3) prevents resuming an earlier saved
run, so start a fresh run without `--resume` using the existing approval if the
recomputed preview hash still matches, or create and approve a new preview if it
no longer matches. An interrupted run does not earn
a fresh decision merely because time has passed.

## Read the local report

Reports group selected parent applications, installations, shared coordinates and
source evidence. Counts for installations, coordinates, incidents and source
reports are different. Unverified counts are separate from verified current
counts. The JSON, HTML and text files stay local with private permissions; HTML
contains no scripts, analytics or external resources. Source links are optional
user-initiated navigation, not automatic requests.

The derived JSON cap is 16 MiB. A result over 256 KiB retains compact outcome,
verification facts, incident IDs, counts and response digest, and is visibly
marked evidence_truncated. Later coordinates continue. Aggregate budget exhaustion
accounts for remaining coordinates as not_run. HTML/text have 24 MiB limits and
explicitly identify omitted display detail. Condition annotations have a 1 MiB /
10,000-row limit. These limits never imply complete coverage. Inspect export
status when a report could not be fully written.

The initial adapter is Linux only and requires Python 3.14 for its own runtime;
it does not provide an OS, container, generic Git or private-registry scanner.
See [complementary checks](complementary-checks.md) for supplier package versions,
backports and the qualified limits of container and Git evidence.

## Integration contracts

The [versioned verification contract](verification-v1.md) specifies canonical bytes,
key lifecycle, freshness and portable synthetic vectors. [Integration limits](integration-limits.md)
distinguish route throttles, bounded deadlines and response retention. These
contracts do not establish Rust conformance or a native Guard integration.

## Reproduce three public decisions

Use the [signed v3 walkthrough](../clients/python/README.md#verify-a-saved-v3-assessment)
with each of these known public inputs. Replace all matching fields in both the
expected artifact and the request. Use the same key history. Include the registry
host in the query and URL-encode the slash in the Git name. These are observed
examples, not permanent verdicts.

| Ecosystem and registry | Name | Exact version | Observed result |
| --- | --- | --- | --- |
| npm, registry.npmjs.org | event-stream | 3.3.6 | affected |
| npm, registry.npmjs.org | event-stream | 3.3.5 | not_affected |
| git, github.com | lodash/lodash | ddfd9b11a0126db2302cb70ec9973b66baec0975 | unknown |

Compare the signed result, coverage, freshness and incident IDs. An excluded
version applies only to the stated evidence. An unknown result requires more
evidence. A later correction can change a decision. Save the original signed bytes,
read the bulletin list's changes cursor and follow the events feed. On a correction
or withdrawal, fetch the individual bulletin again and repeat the signed assessment.
If the cursor expires, refresh the list. A bulletin alone never proves applicability.
