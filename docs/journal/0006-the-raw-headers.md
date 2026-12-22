# 0006 - The raw headers

- **Date:** 2026-12-22
- **Commits:** this commit
- **Decisions:** D-238

> Plain English. The review of 0005's fix found 6 weaknesses in that fix, 4 of them serious. It had checked what Python
> made of a tar, and not the bytes themselves. Now the bytes are read a second time, strictly, and both readings must agree.

## What + why
- The synced files at the lab's fixes (D-225). `CHANGELOG.md` lists what a user notices.
- One rule replaces a list of tricks: two readings that differ in any name, size or place mean that the package is not read.

## Assumptions + risks
- **Assumed:** npm and uv take a plain header at its word. **Would break if:** one of them gives a plain header another
  meaning.
