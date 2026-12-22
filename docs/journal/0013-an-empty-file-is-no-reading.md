# 0013 - An empty file is no reading

- **Date:** 2026-12-22
- **Commits:** this commit
- **Tier:** 2
- **Decisions:** D-247

> Plain English. The review of the last change found that a model which opened nothing could still count as having read a
> package, when the package holds one empty file. No such package would have been called clean, but it would never have
> been read again. Three smaller faults were of the kind where the publisher shapes a file so that our bookkeeping fails.

## What + why
- **The empty file.** It needs no read, so it was counted as read, and the check for an answer without any reading looked at
  that count. It now looks only at files that hold something and were shown or opened.
- **What often runs first.** The count of unread files did not tell a README from a `package.json`. The output says so now.
- **A quote that never matches.** A NUL in each line, or lines of a few characters, kept a true quote from being found.
- **Another encoding.** The raw answer was written in the locale's encoding. About 50 other reads and writes follow it, so
  the command line refuses a locale that is not UTF-8.

## Results
- The review of 28b83ce..b84809a on claude-opus-5-6 reported 1 MEDIUM and 3 LOW findings, the four above.
- The 20 answers measured in journal 0012 are judged the same by the changed code. The suite has 654 tests here.

## Assumptions + risks
- **Assumed:** nobody reads "0 with a name that often runs first" as "everything that runs was read".

## Open questions
None.
