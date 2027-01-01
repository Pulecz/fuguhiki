# 0027 - The scripts of llm_slop_rules 2.44.2, fuguhiki 0.5.17

- **Date:** 2027-01-01
- **Commits:** this commit
- **Tier:** 1
- **Decisions:** no new one; uses D-225, D-296

> Plain English. The script that reads the documents before each commit comes from llm_slop_rules. fuguhiki read the
> versions after the one that lay here and found weak places that this copy had too. They are repaired in 2.44.2, and that
> version has fuguhiki's stamp. So fuguhiki gets a new version number and nothing else.

## What + why
Of the copied files only `scripts/check-standard.sh` changed. Many short items in a branch kept it busy for minutes, and with
it the commit hook. A project's own git settings could name a folder from which it started a program. And it could write its
hooks into another repository when a project came with a prepared `.git`. What each version repaired stands in that project's
`CHANGELOG.md`.

0.5.16 was never tagged on a server. The first public tag is the one of this version.

## Results
- `make test` and `make docs-check` pass.

## Assumptions + risks
- **Assumed:** a worktree or a submodule names its project back, as git writes it. **Would break if:** somebody moved a worktree
  by hand; then `make hook` refuses and says what to type.

## Open questions
None.
