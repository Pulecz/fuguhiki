# 0022 - One rule for what a range shows

- **Date:** 2026-12-25
- **Commits:** this commit
- **Tier:** 2
- **Decisions:** D-272 (amended)

> Plain English. The review of the commit before this one found two weaknesses in its repair. Both are repaired here, and a test
> goes through every pair of kinds of files now, where the last one had only the cases that somebody had thought of.

## What + why
- **A change that git shows was thrown away** when the file is mostly odd bytes and had just got its right to run, while the
  gate counted it as shown. A binary that became such a file had the same fault for longer. One question decides now for every
  change: would a read of the whole new side show this file? The gate counts by the same one.
- **A check that was taken away was shown as nothing.** A project's unchanged copies of the standard's scripts are left out of a
  review; a deleted one was compared with an empty tree. It is compared with what it was.
- **The test:** five kinds of content, with and without the right to run, or no file: each turned into each other one, under a
  plain name and under a licence's name. A range has to show or name every one of them.

## Results
- `make test`: 774 tests here, all passing. The new one fails for 16 pairs on the code before.

## Assumptions + risks
- **Assumed:** the five kinds are all there are, as far as the rules look. A rule that looks at a new property needs a kind that
  has it.

## Open questions
None.
