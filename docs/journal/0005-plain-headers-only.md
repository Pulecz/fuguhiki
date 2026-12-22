# 0005 - Plain headers only

- **Date:** 2026-12-22
- **Commits:** this commit
- **Decisions:** D-237

> Plain English. The review of the fixes of 0004 found 4 more weaknesses. The largest: a tar has several places for the
> name of a file, and Python and npm do not always look at the same one. An archive that uses more than one is now refused.

## What + why
- The synced files at the fixes of the lab (D-225). `CHANGELOG.md` lists what a user notices.
- The rule was checked against the tar code that npm installs with, not against a description of it.

## Assumptions + risks
- **Assumed:** npm 12.2.3 reads a tar as other versions do. **Would break if:** a later version reads a plain header in
  another way.
