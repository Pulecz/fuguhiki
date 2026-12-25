# 0019 - Where a report goes

- **Date:** 2026-12-25
- **Commits:** this commit
- **Tier:** 2
- **Decisions:** D-269

> Plain English. Whoever finds a fault in fuguhiki can see now where to say so: on GitHub, in the open, or in private when it
> is a security report. The README has its logo. No code changes.

## What + why
- **One place for each kind.** `CONTRIBUTING.md` says what a useful issue is and what a pull request needs, `SECURITY.md` names
  the private way, and GitHub's issue chooser and `repo.toml` lead to the same places. The first commit of the day still named a
  form on another site for security reports; the second one corrected it.
- **A missed weakness is an issue.** That fuguhiki did not find something in another project is no security problem of
  fuguhiki. It is worth an issue, without the details of anything that is not fixed yet.
- **`AGENTS.md`** sends agents other than Claude Code to `CLAUDE.md`.

## Results
- Texts and one picture only; the code is the one of 0.5.14.

## Assumptions + risks
- **Assumed:** both addresses work on the day of the first push; private reports are switched on in GitHub's settings.

## Open questions
None.
