# 0016 - A stop is worked out once

- **Date:** 2026-12-22
- **Commits:** this commit
- **Tier:** 2
- **Decisions:** D-250

> Plain English. When the model's own safeguards stop on a package, that is an alarm. fuguhiki looked for it twice: once while
> it read the answer, and again in the saved log. The last fix kept the alarm through every error except one in that second
> look. There is no second look now.

## What + why
- **One place.** `invoke.parse` has the events in hand, so it says whether there was a stop, whatever else is wrong with the
  call. The package reader takes it from there, in the normal case and in the error case.
- **Why not one more guard.** Three fixes in a row each added a guard to the same ten lines, and each left a case. The fault
  was that the same thing was worked out in two places.

## Results
- The review of b48139f..32b2ac4 on claude-opus-5-6 reported 1 LOW finding, the point above.
- The 20 answers measured in journal 0012 are judged the same by the changed code. The suite has 663 tests here.

## Assumptions + risks
- **Assumed:** the CLI goes on writing its two kinds of events for a stop. If it renames them, the call is INCONCLUSIVE or an
  ERROR by the other rules of `parse`, and not a flag.

## Open questions
None.
