# 0004 - Refused, not guessed

- **Date:** 2026-12-22
- **Commits:** this commit
- **Decisions:** D-236

> Plain English. The review of 0003's fixes found 13 more weaknesses, nearly all of one kind: fuguhiki guessed how an
> installer reads an odd archive, and guessed wrong. It no longer guesses: such an archive is refused and named.

## What + why
- The synced files at the lab's fixes (D-225). `CHANGELOG.md` lists what a user notices.
- Texts that cited the decisions of repositories nobody outside can read now say the rule in words.

## Assumptions + risks
- **Assumed:** honest packages do not have such archives. **Would break if:** a common build tool writes them; the reader
  then says that it did not read the package, which is loud.
