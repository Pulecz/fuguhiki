# 0003 - The fixes reviewed, and what that found

- **Date:** 2026-12-22
- **Commits:** this commit
- **Decisions:** D-235

> Plain English. The same model read the fixes of 0002. None of the old weaknesses came back, but it found 26 new ones,
> most in the check of lockfiles at commit and in the reader of newly added packages. This commit closes them.

## What + why
- The synced files at the lab's fixes (D-225). `CHANGELOG.md` lists what a user notices.
- The pattern behind most of them: fuguhiki has to do exactly what the installer does. A name is compared whole, an
  archive is unpacked the way npm and pip unpack it, and the file that is read is the one that installs.

## Assumptions + risks
- **Assumed:** this range is reviewed as well before the stamp. **Would break if:** the stamp were made without it; the
  gate asks for a review of every commit.
