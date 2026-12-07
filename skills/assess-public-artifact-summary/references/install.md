# Install SmithGuard Agent Summaries

Package version: 0.3.1 (Apache-2.0). Instructions checked December 7, 2026.

SmithGuard Agent Summaries has two independent pieces:

1. **Hosted summary endpoint** (required for live lookups):
   - Streamable HTTP MCP: `https://api.smithguard.io/mcp/summaries` (exposes one
     read-only tool: `assess_public_artifact_summary`, no account or API key).
   - REST JSON API: `POST https://api.smithguard.io/v1/artifacts/assessment-summary`
   - Compact OpenAPI 3.1 schema (for ChatGPT Custom GPT Actions and REST tools):
     `https://api.smithguard.io/v1/openapi-summary.json`
2. **This skill folder** (`skills/assess-public-artifact-summary/`, optional
   instructions only — no executables, hooks, local servers or telemetry).

Your AI client or model provider may have its own account, plan, administrator
or retention terms. Never enter credentials into this skill or run an unofficial
local SmithGuard server.

## 1. Connect the hosted MCP endpoint (pick your harness)

All harnesses below use the exact same public read-only Streamable HTTP URL:
`https://api.smithguard.io/mcp/summaries`

### Claude Code

Project-scoped (creates/updates `.mcp.json` in the current project):

```bash
claude mcp add --transport http smithguard-summaries --scope project https://api.smithguard.io/mcp/summaries
```

User-scoped (available across projects):

```bash
claude mcp add --transport http smithguard-summaries --scope user https://api.smithguard.io/mcp/summaries
```

### Claude Desktop and Claude.ai

In **Customize -> Connectors (individual) or Organization settings -> Connectors (authorized workspace owner) -> Add custom connector**, enter:
- Name: `SmithGuard Summary`
- Remote MCP server URL: `https://api.smithguard.io/mcp/summaries`
- Authentication: None (public read-only)

### OpenAI Codex CLI and App

User-scoped via CLI:

```bash
codex mcp add smithguard-summaries --url https://api.smithguard.io/mcp/summaries
```

Or merge into `.codex/config.toml` (project or `~/.codex/config.toml`):

```toml
[mcp_servers.smithguard-summaries]
url = "https://api.smithguard.io/mcp/summaries"
```

### ChatGPT (two options; unverified third-party cloud UI)

1. **ChatGPT MCP Connector / Plugins** (plan and workspace administrator
   permissions required; Business/Enterprise/Edu workspaces may require admin
   approval to enable custom MCP apps/connectors):
   In ChatGPT's Apps/Connectors settings (or Developer Mode), add a custom
   remote MCP server pointing to `https://api.smithguard.io/mcp/summaries` with
   no authentication. If SmithGuard's tool schema changes later, refresh or
   reconnect the server in ChatGPT settings so ChatGPT reloads the schema.
2. **Legacy Custom GPT Action, for an existing editable, unmigrated GPT only.** Standard retirement is December 11, 2026. FedRAMP and qualifying Enterprise workspaces with an approved deferral may have until February 28, 2027. Check your account notice and [OpenAI’s retirement guidance](https://help.openai.com/en/articles/20001519-custom-gpt-retirement-and-migration-faq). New users should follow the remote MCP instructions above. If eligible:
   In the GPT Builder under **Configure -> Actions -> Import from URL**, paste:
   `https://api.smithguard.io/v1/openapi-summary.json`
   Set Authentication to **None** and link `https://smithguard.io/privacy/` as
   the privacy policy URL.

### Antigravity (`agy`)

Merge into your Antigravity MCP config (`mcp_config.json`):

```json
{
  "mcpServers": {
    "smithguard-summaries": {
      "serverUrl": "https://api.smithguard.io/mcp/summaries"
    }
  }
}
```

### T3 Code

In your T3 Code MCP server settings (or underlying provider MCP config), add a
remote Streamable HTTP server for `https://api.smithguard.io/mcp/summaries`.

### Cursor

Merge into `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global):

```json
{
  "mcpServers": {
    "smithguard-summaries": {
      "url": "https://api.smithguard.io/mcp/summaries"
    }
  }
}
```

### Windsurf

Merge into `~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "smithguard-summaries": {
      "serverUrl": "https://api.smithguard.io/mcp/summaries"
    }
  }
}
```

### Gemini CLI

Streamable HTTP in Gemini CLI uses `httpUrl` (not `url`, which Gemini CLI treats as SSE):

```json
{
  "mcpServers": {
    "smithguard-summaries": {
      "httpUrl": "https://api.smithguard.io/mcp/summaries"
    }
  }
}
```

### Zed

Merge into Zed's `settings.json` under `context_servers`:

```json
{
  "context_servers": {
    "smithguard-summaries": {
      "url": "https://api.smithguard.io/mcp/summaries"
    }
  }
}
```

### OpenCode

Merge into `opencode.json` under `mcp`:

```json
{
  "mcp": {
    "smithguard-summaries": {
      "type": "remote",
      "url": "https://api.smithguard.io/mcp/summaries"
    }
  }
}
```

### Cline (unverified configuration option)

In Cline's `cline_mcp_settings.json`, set `"type": "streamableHttp"` explicitly
(omitting `type` causes Cline to default to legacy SSE):

```json
{
  "mcpServers": {
    "smithguard-summaries": {
      "type": "streamableHttp",
      "url": "https://api.smithguard.io/mcp/summaries"
    }
  }
}
```

### Continue (unverified configuration option)

Add a remote Streamable HTTP MCP server entry pointing to
`https://api.smithguard.io/mcp/summaries` using the client's documented
Streamable HTTP transport type and URL key. No headers, cookies or API tokens
are needed.

Existing installations may call this connection `smithguard-summary`. Check its URL before adding or removing an entry. Reuse the existing name when its URL is exactly `https://api.smithguard.io/mcp/summaries`.

## 2. Install the skill folder

You can either copy `skills/assess-public-artifact-summary/` directly from the
`SmithLabsLLC/smithguard-core` repository, or download the versioned ZIP from
the official `SmithLabsLLC/smithguard-core` GitHub release (tag
`summary-skill-v0.3.1`), verify its SHA-256 against
`SHA256SUMS.txt` (a checksum confirms matching download bytes; it is not an
independent publisher signature), and keep the complete
`assess-public-artifact-summary/` folder together:

| Harness | Project path | Personal path | Explicit invocation |
| --- | --- | --- | --- |
| Claude Code | `.claude/skills/assess-public-artifact-summary/` | `~/.claude/skills/assess-public-artifact-summary/` | `/assess-public-artifact-summary` |
| Codex CLI / App | `.agents/skills/assess-public-artifact-summary/` | `~/.agents/skills/assess-public-artifact-summary/` | `$assess-public-artifact-summary` |
| Antigravity (`agy`) | `.agents/skills/assess-public-artifact-summary/` | `~/.gemini/config/skills/assess-public-artifact-summary/` | `/assess-public-artifact-summary` |
| T3 Code / Cursor / Windsurf / other Agent Skills clients (unverified) | `.agents/skills/assess-public-artifact-summary/` (or client skill path) | Client personal skills folder | Client documented invocation |

Inspect any existing folder before replacing it, avoid duplicate copies across
project and personal paths, and reload/restart the client if needed.

## 3. Quick verification check

1. Confirm the installed skill version is `0.3.1` and `assess_public_artifact_summary`
   is the only tool exposed by the `smithguard-summaries` connection.
2. Run one explicit public coordinate check (for example `npm` `event-stream`
   `3.3.6`, `pypi` `django` `2.2.17`, `go` `github.com/gin-gonic/gin` `1.9.1`,
   or `rust` `serde` `1.0.200`) and confirm the response states unsigned
   service-issued evidence, `assessment.schema_version` (`2.4.0` or `2.5.0`),
   timestamps/expiry, `source_freshness[].unresolved_record_count`, and
   coverage/omission limits.
3. Ask the agent to check `"latest"` or a fake private package name (such as
   `npm` `@private-example/fake-internal` `1.0.0`, or a synthetic placeholder
   lockfile rather than any real project file) and confirm it refuses and asks
   for one explicit exact public coordinate instead. Never point a refusal test
   at a real private lockfile or repository.

Note: Testing one client version does not prove compatibility with untested
harnesses, cloud workspaces or mobile apps.

## 4. Updates and removal

Pin a versioned release archive and compare its checksum before replacing the
folder. To remove SmithGuard Agent Summaries, delete only the
`assess-public-artifact-summary/` folder and remove the `smithguard-summaries`
MCP server entry using your client's normal settings.

Service terms and privacy details:
- https://smithguard.io/terms/
- https://smithguard.io/privacy/
- https://smithguard.io/agents/

Official references checked for these installation conventions:
- https://learn.chatgpt.com/docs/build-skills
- https://learn.chatgpt.com/docs/extend/mcp
- https://code.claude.com/docs/en/skills
- https://code.claude.com/docs/en/mcp
- https://antigravity.google/docs/skills
- https://agentskills.io/specification
