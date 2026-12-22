# 0002 - What the release review found, fixed

- **Date:** 2026-12-22
- **Commits:** this commit
- **Decisions:** D-229 to D-234

> Plain English. Before a release a model reads the whole project and looks for weaknesses. It found many here: ways
> for the author of reviewed code to hide a change, to silence a scanner, or to have fuguhiki open a file it should not.
> This commit closes them. The same model then reads the changes before anything is released.

## What + why
- The synced files at the lab's fixes (D-225). `CHANGELOG.md` lists what a user notices.
- Most weaknesses need a hostile project or package. fuguhiki exists for those, so they were fixed before the release.
- Two points are declined, with the reason in D-231 and D-234.

## Assumptions + risks
- **Assumed:** each fix does what its test shows. **Would break if:** fix and test share a mistake; the review of this
  range is there to look for that.
