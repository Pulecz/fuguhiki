# 0000 - The first public cut, fuguhiki 0.5.13

- **Date:** 2026-12-19
- **Commits:** root
- **Decisions:** D-214, D-219, D-221, D-225

> Plain English. This repository starts here, with no history: the code of fuguhiki 0.5.13, copied from the owner's
> private lab, and a few files of its own. Every commit passes a check for private data before it is made.

## What + why
- The synced files come from the lab's `tools/public-sync.py`, run on the lab's HEAD (D-225).
- This repository's own files are CLAUDE.md, DESIGN.md, JOURNAL.md and this journal.
- `.release-check` holds the release check's rulings for 4 hits that are not private data (the sandbox's own home
  directories and a test's planted read of one), each with its reason.

## Assumptions + risks
- **Assumed:** the decisions restated in DESIGN.md are the ones a reader needs. **Would break if:** a reader meets a
  D-nnn id in the code that the ledger does not restate; the lab then restates it in a later cut.
- **Risk:** a `.release-check` count must match the tree and its history exactly, so a change to a ruled file
  changes it (D-220 in the lab).
