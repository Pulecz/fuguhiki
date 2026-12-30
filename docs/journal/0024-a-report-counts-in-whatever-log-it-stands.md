# 0024 - A report counts in whatever log it stands

- **Date:** 2026-12-30
- **Commits:** this commit
- **Tier:** 2
- **Decisions:** D-275 (corrected)

> Plain English. The review of the commit before this one found that a finding which had come back could still be closed. That
> is repaired here, with a test.

## What + why
A repaired finding is closed when a later review was shown its file and stayed silent, and it stays open when any run reported
it after its repair. `own review --entry-points`, a call of its own, keeps its rows in a second log. `own settle` did not look
there for a report, so such a finding was closed by the next silent review, and the gate no longer counted it. It looks into
both logs now. A HIGH finding was never touched by this, since those are only named.

## Results
- `make test`: 825 tests here, all passing. The new one fails on the code before.

## Assumptions + risks
- **Assumed:** the two logs are all that hold findings of a review. The logs of the fuzzer and of the package reader hold
  findings of their own kind, which `own settle` never closes.

## Open questions
None.
