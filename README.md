# Crash Dummy

**Crash-test the app you built (with Lovable, Bolt, Replit, Cursor…) before your users do.**

Crash Dummy sends two test users into your app. Dummy B tries to read Dummy A's data. If it can, so
can your users. It also looks at what any stranger sees: secrets in your JavaScript, files that
shouldn't be public, CORS, source maps and security headers. You get a Safety Rating, a replay of
every crash, and repair prompts for the tool you built with.

> **Alpha (0.1.0-alpha.0).** Scan only apps you own or are explicitly authorized to test (see
> [Authorized use, scope & disclaimer](#authorized-use-scope--disclaimer)). Crash Dummy refuses any
> app whose ownership you haven't proven.

Node 24 or later is required. The package is `@crashdummy-dev/cli`, and its commands are
`crashdummy-dev` and `crashdummy-dev-mcp`. The examples below use `npx`. If you install it
(`npm i -g @crashdummy-dev/cli@alpha`), run `crashdummy-dev …` directly.

## Quickstart: the CLI

```sh
# 1. Prove you own the app. This prints a token and three ways to publish it:
#    a <meta> tag, /.well-known/crashdummy.txt, or a DNS TXT record.
npx --package @crashdummy-dev/cli@alpha crashdummy-dev verify init https://your-app.example

# 2. Publish the token, then check it:
npx --package @crashdummy-dev/cli@alpha crashdummy-dev verify check https://your-app.example

# 3. Crash-test it. Passive mode shows what any stranger sees, with no accounts needed:
npx --package @crashdummy-dev/cli@alpha crashdummy-dev scan https://your-app.example
```

`scan` prints the Safety Rating and the findings. It also writes the report, a Crash Replay and a
Fix Plan to `.crashdummy/scans/<id>/` (gitignored). After you've fixed something, run
`crashdummy-dev recrash <scanId>`. A finding is reported **fixed** only when the re-crash tests the
same input again and sees it come back safe, and the proof is shown. Otherwise it's reported as "not
seen in this run (not re-verified)".

**Full mode** signs in as two test accounts and checks whether one can read the other's data:

```sh
npx playwright-core install chromium-headless-shell   # once: the browser it signs in with
npx --package @crashdummy-dev/cli@alpha crashdummy-dev scan https://your-app.example --mode full \
  --accounts accounts.json --authorization authorization.json
```

- **What full mode sends.** While the dummies sign in and browse, the browser forwards only:
  - reads (`GET`, `HEAD`, `OPTIONS`);
  - the sign-in request itself, which creates a session;
  - Supabase Auth `/auth/v1/token`;
  - storage sign and list calls, which write no row;
  - database functions, sent as `GET` so PostgREST runs them read-only.

  It holds back every other write the app tries to make. The checks themselves only send reads.
  Reads can still have side effects in some apps: a `GET` that changes data, a sign-in that's
  logged or counted.

- **Use staging and synthetic accounts.** Point full mode at a staging copy when you can, with two
  test accounts that you created and that hold only synthetic data. Never use real users'
  accounts.
- **`authorization.json`** is a local self-attestation: your own signed statement (who, when, for
  which origin) that you're authorized to test this app with these accounts. Crash Dummy checks
  that it exists and matches the origin. It doesn't verify it with anyone, and it doesn't make the
  test lawful by itself.

`crashdummy-dev scan --help` shows the accounts file format.

### Useful flags and exit codes

| Flag                   | What it does                                                                        |
| ---------------------- | ----------------------------------------------------------------------------------- |
| `--fail-on <severity>` | exit 3 if a confirmed finding is at least `scratch`, `dent`, `crash` or `totaled`   |
| `--fail-on-incomplete` | exit 4 if the rating is incomplete (a check didn't run or couldn't judge a request) |
| `--markdown <file>`    | also write a Markdown summary, for CI                                               |
| `--json`               | print the result as JSON                                                            |
| `--builder <tool>`     | pick repair prompts for `lovable`, `bolt`, `replit`, `cursor`, `v0` or `base44`     |

| Exit code | Meaning                                                      |
| --------- | ------------------------------------------------------------ |
| 0         | finished, and no gate was hit                                |
| 1         | error                                                        |
| 2         | refused: ownership not verified, or no consent for full mode |
| 3         | `--fail-on` threshold reached                                |
| 4         | `--fail-on-incomplete`: the rating is incomplete             |

## Quickstart: the GitHub Action

The Action runs a crash test in your workflow. It posts the summary to the job summary, or as a PR
comment if you ask, and fails the job when a confirmed finding reaches your threshold. **An
incomplete crash test always fails the job: it never shows as passing.**

1. Enroll the app for CI once:
   `npx --package @crashdummy-dev/cli@alpha crashdummy-dev verify init https://your-app.example --ci`.
   It prints two things:
   - a **token**: publish it on your app, and keep publishing it;
   - a private **enrollment secret**: store it as the repository secret
     `CRASHDUMMY_ENROLLMENT_SECRET`, and never publish it.
2. Add the step below.

```yaml
jobs:
  crash-test:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write # only for comment: "true"
    steps:
      - uses: RonRosenzwieg/crashdummy-dev/action@v0
        with:
          url: https://your-app.example
          enrollment-secret: ${{ secrets.CRASHDUMMY_ENROLLMENT_SECRET }}
          fail-on: dent # scratch | dent | crash | totaled
          comment: "true" # also post the summary on pull requests
```

The token is derived from the secret. On every run, the Action re-derives the token and checks that
the live app publishes it, so reading a public token is never enough to scan an app. Without the
secret, it refuses. The public summary shows only check names, severities and counts. Run the CLI
to see the details. Outputs: `exit-code`, `rating` and `incomplete`. For full mode, also set
`mode: full`, `accounts-file` and `authorization-file`. Write those files from secrets in an earlier
step, and never commit them.

## Quickstart: MCP (for coding agents)

`crashdummy-dev-mcp` lets an agent like Claude Code or Cursor crash-test the app it's building and
work through the Fix Plan. It's in early access: the agent can run passive checks only.

```sh
claude mcp add crashdummy -- npx --package @crashdummy-dev/cli@alpha crashdummy-dev-mcp
```

For other clients, add
`{ "command": "npx", "args": ["--package", "@crashdummy-dev/cli@alpha", "crashdummy-dev-mcp"] }`
to their MCP config. The tools are `verify_ownership`, `crash_test`, `get_status`, `get_fix_plan`
and `recrash`.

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
  liability is limited as the licenses state (see [License](#license)).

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

## License

The CLI and MCP wrappers are MIT. The engine they bundle is FSL-1.1-ALv2: you can use it for
anything except a competing commercial product or service, and each version becomes Apache 2.0
after two years. The combined bundles are also subject to the FSL as a whole. The package ships
both texts (`LICENSE`, `bundle/LICENSE-ENGINE.md`) and the bundled third-party notices. See
[LICENSING.md](https://github.com/RonRosenzwieg/crashdummy-dev/blob/main/LICENSING.md).
