# 0021 - Only what was shown was read

- **Date:** 2026-12-25
- **Commits:** this commit
- **Tier:** 2
- **Decisions:** D-272 (new; amends D-261)

> Plain English. The review of 0.5.15, made for its stamp, found three weaknesses in code that was new in it. Two of them made
> the gate say "read" about something that no reviewer had seen. All three are repaired here.

## What + why
- **A file that was left out counted as read.** A review names licence texts and binaries and does not show them. The gate's sum
  over the parts of a project took them as read, and a later change that let such a file run showed its mode alone. The sum
  counts only what a call showed, and a review of a range shows such a file whole.
- **A read that failed was forgotten** when a range from before it had read the same files. Each run has a place in time now,
  and a failure takes back every read of those files that began before it ended.
- **A NUL in a file name that the reviewer gave ended `own check`** with an error. It is replaced where the answer comes in, and
  so is half a character pair, which would have ended a review when its finding was stored.

## Results
- `make test`: 772 tests here, all passing. Five of them are new and fail on the code before.

## Assumptions + risks
- **Assumed:** the content and the mode of a file decide alone whether a review shows it. If the rule of what is left out
  changes, an earlier read is judged by the new rule; one that shows more makes the gate ask for more.

## Open questions
None.
