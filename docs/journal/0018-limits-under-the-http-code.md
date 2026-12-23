# 0018 - The limits hold for each part of an answer

- **Date:** 2026-12-23
- **Commits:** this commit
- **Tier:** 2
- **Decisions:** D-253

> Plain English. The last change gave every download a limit in size and in time. An attack on that change, by hand
> and before its review, got past both. A server could still hold a commit by sending the small parts around the
> content slowly, and a redirect could make fuguhiki read any amount of data. Both are closed.

## What + why
- **Time.** Python reads the headers, the size of each chunk and the lines after the last chunk by itself, and no code
  of fuguhiki runs in between. The clock is now asked before every read of the socket, under Python's HTTP code.
- **Size.** Before Python follows a redirect it reads that answer's whole body. It is closed unread now.
- **Found on the way.** A redirect stays on its host now. The address of the list of PyPI's top names is the one its
  old address leads to. The tarball of npm-high-impact is taken from npm's registry only. A first release that is no
  date is not cached: one bad answer would have stopped every later commit with that package.

## Results
- Slow headers, chunk sizes, trailers and body from a real local server: each ends when its time is over.
- crates.io, PyPI, npm, Go, GitHub and the two name lists answer as before. The suite has 670 tests here.

## Assumptions + risks
- **Assumed:** no registry redirects a package's page to another host. If one moves, the commit check ends with exit
  code 2 and names the address.

## Open questions
None.
