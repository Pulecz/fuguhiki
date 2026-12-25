# 0019 - Where a report goes

- **Date:** 2026-12-25
- **Commits:** this commit
- **Tier:** 2
- **Decisions:** D-269

> Plain English. Whoever finds a fault in fuguhiki can see now where to say so: an issue or a pull request on GitHub, and a
> security report in a private form. The README has its logo. No code changes.

## What + why
- **One place for each kind.** `CONTRIBUTING.md` says what a useful issue is and what a pull request needs, `SECURITY.md` names
  the private form, and GitHub's issue chooser and `repo.toml` lead to the same places.
- **A missed weakness is an issue.** That fuguhiki did not find something in another project is no security problem of
  fuguhiki. It is worth an issue, without the details of anything that is not fixed yet.
- **`AGENTS.md`** sends agents other than Claude Code to `CLAUDE.md`.

## Results
- Texts and two pictures only; the code is the one of 0.5.14.

## Assumptions + risks
- **Assumed:** both addresses exist on the day of the first push.

## Open questions
None.
