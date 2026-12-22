# 0014 - No object for each word of a file

- **Date:** 2026-12-22
- **Commits:** this commit
- **Tier:** 2
- **Decisions:** D-248

> Plain English. The last change compared a quote with a file by cutting the file into words. Python makes an object of each
> word, so a large file of tiny words, which a package may hold, took 2 GB. A machine short of memory would have ended the
> run there, loudly, with the other packages unread.

## What + why
- **The quote check** leaves white space out with a translation table now, which makes one string.
- **The same kind, found by looking for it:** the check whether a file was read whole cut the file into lines, also when the
  model had read one page of it. It counts the line ends first now.
- **The end of the run:** an unforeseen error while an answer is judged is that package's alone.

## Results
- The review of b84809a..71f6b6f on claude-opus-5-6 reported 1 LOW finding, the first point above.
- A file of 100 MB, peak memory before and after: quotes 2.05 GB and 0.28 GB, lines 1.94 GB and 0.22 GB.
- The 20 answers measured in journal 0012 are judged the same by the changed code. The suite has 658 tests here.

## Assumptions + risks
- **Assumed:** the repositories a user reviews with `own review` hold no file of 100 MB of short lines; three counts there
  still split a file into lines.

## Open questions
None.
