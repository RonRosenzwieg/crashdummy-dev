# Licensing

Crash Dummy has two parts, under two licenses.

| Part                                                                                                                                   | Where                                                                                                          | License                                                                                               |
| -------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| **The engine:** recon, the checks, the browser that signs the dummies in, the core runner and safety model, the engine API, the report | `packages/browser`, `packages/checks`, `packages/core`, `packages/engine`, `packages/recon`, `packages/report` | [FSL-1.1-ALv2](./packages/core/LICENSE.md) (Functional Source License 1.1, Apache 2.0 future license) |
| **The wrappers:** the CLI, the MCP server, the GitHub Action                                                                           | `apps/cli`, `apps/mcp`, `action/`                                                                              | [MIT](./apps/cli/LICENSE)                                                                             |

Copyright 2026 Ron Rosenzwieg.

## In plain words

- **The wrappers are MIT.** Use them, change them, build your own integrations on top of them.
- **The engine is source-available under the FSL.** You may read it, run it, change it and use
  it for anything (testing your own apps, internal tools, research), **except** offering it, or
  something built from it, as a competing commercial product or service. That's the "Competing
  Use" the license defines.
- **Each version becomes Apache 2.0 two years after it's released.** From then on, that version
  has no competing-use restriction.

This summary is for convenience. The license texts are what count.

## The npm package `@crashdummy-dev/cli`

The package ships the CLI and the MCP server as bundles, and the bundles include the engine code.
So the package's license field is **`MIT AND FSL-1.1-ALv2`**, and its `LICENSE` opens with a
scope notice saying so:

- the CLI and MCP wrapper code is MIT (`LICENSE`);
- the bundled engine code is FSL-1.1-ALv2 (`bundle/LICENSE-ENGINE.md`);
- the combined bundles, as a whole, are also subject to FSL-1.1-ALv2, including its Competing Use
  restriction;
- the third-party packages compiled in keep their own licenses (`bundle/THIRD-PARTY-NOTICES.md`).

Using the package to crash-test your own apps is a permitted purpose under both licenses.

## Other folders

The test fixtures (`fixtures/`), scripts and docs are part of this repository for development.
They aren't distributed as packages.
