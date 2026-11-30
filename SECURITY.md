# Security policy

## Reporting a vulnerability

If you find a security issue in Crash Dummy itself (the CLI, the MCP server, the GitHub Action or
the engine), report it privately through GitHub's **"Report a vulnerability"** button on this
repository (Security → Advisories). Please don't open a public issue.

Include what you found, how to reproduce it, and the version (`crashdummy-dev --version`). We'll
acknowledge the report within a few days and keep you updated until it's fixed.

## Scope

**In scope:** a way to make Crash Dummy scan a target whose ownership wasn't proven; a way to leave
the verified scope; a way to make it write to the app it tests; data from a scanned app persisted
or leaked where it shouldn't be (reports, the ledger, CI summaries, logs); and bypasses of the CI
enrollment secret.

**Out of scope:** findings in apps you scanned with Crash Dummy. Report those to the app's owner.

Only test Crash Dummy against apps you own or are explicitly authorized to test.
