# 0007 - Compared whole

- **Date:** 2026-12-22
- **Commits:** this commit
- **Decisions:** D-239

> Plain English. The review of 0006's fix found 3 gaps, each a comparison that left something out: a hash without its file,
> a link without its target, a name in one of its spellings.

## What + why
- The synced files at the lab's fixes (D-225). `CHANGELOG.md` lists what a user notices.

## Assumptions + risks
- **Assumed:** uv writes the URL that PyPI's own answer gives. **Would break if:** it wrote another form; the package is then
  not read, and the terminal says so.
