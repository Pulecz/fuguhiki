# 0017 - Limits for every download, and a stop that is only counted

- **Date:** 2026-12-22
- **Commits:** this commit
- **Tier:** 2
- **Decisions:** D-251, D-252

> Plain English. fuguhiki asks package registries about each new dependency. It read whatever came back, however much and
> however slowly. Now every answer has a limit in size and in time. The second point: a stop of the model that is reported
> only as a number now counts as the alarm it is.

## What + why
- **The download.** The commit check had no limit in size, the package reader had one, and neither had a limit for the whole
  time: Python's timeout starts again with each read. One function does it for all three places that download.
- **Cut short.** An answer that ends early is an error now. A Go checksum answer is plain text, so half of one would have
  passed for a whole one.
- **The counted stop.** The count has always been 0, so the last change left the case out. An alarm known to be missed is not
  left out.

## Results
- The review of 32b2ac4..a080c0e on claude-opus-5-6 reported 2 LOW findings; the download fault was older than the change.
- Four real registries (crates.io, PyPI, npm, Go) answer as before. The suite has 667 tests here.

## Assumptions + risks
- **Assumed:** no package that a user adds has a registry document over 64 MB. If one does, the commit check ends with exit
  code 2 and says so.

## Open questions
None.
