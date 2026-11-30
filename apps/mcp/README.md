# Crash Dummy MCP server

Lets your coding agent crash-test the app it's building, before you deploy.

**Early access:** passive crash tests only. That means what any stranger can see, using read-only
requests. Full mode with test accounts isn't available over MCP yet.

## The loop

1. `verify_ownership`: proves you own the app. If it isn't verified yet, the tool returns a token and
   tells you where to put it (a meta tag in your root layout is easiest). Deploy, then call it again.
2. `crash_test`: returns a Safety Rating and a `scanId`.
3. `get_fix_plan`: returns an ordered plan, with a repair prompt for your builder.
4. `recrash`: shows what's fixed (re-verified, each with its proof: the scan, what was observed and the redacted requests), what's still broken, what's new, and what it no longer sees but couldn't re-verify ("not re-verified").

`get_status` follows a scan you started with `wait: false`.

## Setup

Claude Code:

```sh
claude mcp add crashdummy -- npx --package @crashdummy-dev/cli@alpha crashdummy-dev-mcp
```

Cursor (`.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "crashdummy": {
      "command": "npx",
      "args": ["--package", "@crashdummy-dev/cli@alpha", "crashdummy-dev-mcp"]
    }
  }
}
```

Scans and ownership challenges are stored in `.crashdummy/` in the folder the server starts in, and
the engine writes a `.gitignore` inside that folder, so scan evidence is never committed. Set
`CRASHDUMMY_DATA_DIR` to use another folder.

## How it works

The server ships in the `@crashdummy-dev/cli` package, as its `crashdummy-dev-mcp` command. It's a
thin layer over the Crash Dummy engine. Tool schemas are the
engine's own contracts, and errors come back typed (`not-verified`, `invalid-input`…) with a hint
that tells the agent what to do next. In early access the engine runs in the server process on your
machine.

## Authorized use, scope & disclaimer

**Scan only what you own or are explicitly authorized to test.** That includes every backend
Crash Dummy discovers and tests (your Supabase project, for example) and the test accounts you
give it.

- **The ownership gate is a technical safeguard, not legal permission.** Publishing a token proves
  you control a site. It doesn't make a test lawful, and it doesn't grant rights over services you
  don't own.
- **Follow the law and your providers' terms.** Security testing can be restricted by law and by
  the terms of your hosting, backend or builder platform. Some require written approval before
  any testing. Getting the permissions you need is your responsibility.
- **This is not a security audit.** These are automated, point-in-time checks of a limited set of
  issues. A 5/5 rating or a "Passed" gate is not a guarantee that the app is secure.
- **No warranty.** The software is provided "AS IS", without warranty of any kind, and the authors'
  liability is limited as the licenses state (see [LICENSING.md](../../LICENSING.md)).

Crash Dummy is not affiliated with, endorsed by or sponsored by Lovable, Bolt, Replit, Cursor, v0,
Base44 or Supabase. Their names are used only to describe compatibility.

## Privacy & data

- **No telemetry.** Crash Dummy sends nothing to its authors: no analytics, no usage data, no crash
  reports.
- **What it contacts:**
  - the app you scan;
  - the backends it admits into scope (the app's own Supabase project, for example);
  - DNS, for TXT ownership records and for resolving hosts;
  - npm, when `npx` downloads the package;
  - Playwright's download servers, if you install the browser for full mode.
- **What it stores locally**, in `.crashdummy/` (gitignored):
  - scan folders: the report, replay, fix plan, audit log and scan record;
  - `ledger.jsonl` (finding ids, hashes and redacted outcomes) and `challenges.json` (your
    ownership tokens and CI challenges).

  Response bodies and other users' data are never stored: reports keep counts, hashes and
  redacted snippets. These local files can still hold the **full target URL** you scanned (query
  string included), request URLs in the audit log with identifiers in them, and, for full mode,
  the **authorization metadata** you signed (who, when, which origin, your statement). Review them
  before you share them.

- **Retention:** scan folders older than 30 days are deleted **when a later scan starts**. An
  install that never scans again keeps them until you delete `.crashdummy/`. `ledger.jsonl` and
  `challenges.json` are never deleted automatically.

- **The GitHub Action** writes a summary to the job summary and, if you enable it, a PR comment.
  Both are built from fixed templates: check names, severities and counts.
- **Over MCP,** whatever the tools return goes to your agent, and from there to your LLM provider.
  That's under that provider's terms.
