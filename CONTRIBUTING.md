# Contributing

Thanks for your interest in Crash Dummy.

This repository is a **read-only mirror**: each release gets a clean snapshot of its source.
Development happens elsewhere, so pull requests here can't be merged directly. They're still
welcome as proposals.

- **Bugs and ideas:** open an issue. For security issues, see [SECURITY.md](./SECURITY.md).
- **Code:** open a pull request describing the change. If we take it, we'll apply it upstream and
  credit you in the next release.

## Contributor License Agreement (CLA)

Before we can use a contribution, you need to agree to our Contributor License Agreement. It lets us
license your contribution under the project's licenses: MIT for the wrappers, FSL-1.1-ALv2 for the
engine (see [LICENSING.md](./LICENSING.md)), and future licenses of the project. We'll ask you to
sign it on your first pull request. Contributions without a signed CLA can't be accepted.

## Ground rules

- Every check needs tests, including one that proves it reports nothing on a fixed app.
- Never point Crash Dummy at an app you don't own or aren't authorized to test, including in
  tests: use local fixtures.
