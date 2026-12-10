# Contributing to oauth-wag

Thanks for helping. This is a small security-sensitive library, so changes are reviewed carefully.

## Setup

```bash
npm ci
npm run lint && npm run typecheck && npm test && npm run build && npm run e2e
```

Node 20 or newer. The only runtime dependency is `jose`; adding another needs a discussion first.

## Workflow

- **Gitflow.** Branch `feature/<topic>` from `develop`, open the pull request against `develop`. Releases are cut as `release/x.y.z` and merged to `main` with a `vX.Y.Z` tag.
- **Conventional commits**: `feat(core): ...`, `fix(keys): ...`, `docs: ...`, `chore: ...`. Breaking changes use `!` or a `BREAKING CHANGE:` footer.
- **Changesets.** Add one with `npm run changeset` for any user-facing change.
- **Tests.** Every verification rule needs a passing and a failing test. Core coverage stays at or above 95% lines.
- **Spec questions.** If the draft or a platform's documentation is ambiguous, say what you chose and why in the pull request. Do not guess silently.

## Security-relevant changes

Anything that loosens a check (algorithms, audience, time, key sources, replay) needs a test showing the attack it prevents is still rejected. Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## Conduct

Be kind and professional. This project follows the [Contributor Covenant 2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/). Report problems through a private GitHub security advisory contact on the repository.

## Licence

By contributing you agree that your contributions are licensed under the MIT licence of this repository.
