# 0012 - The package reader says what it read, and text cannot attach a file

- **Date:** 2026-12-22
- **Commits:** this commit
- **Tier:** 2
- **Decisions:** D-245, D-246

> Plain English. The reader of new dependencies promised "what runs first was read" and guessed what that is. It now
> promises nothing: it shows the model everything when it fits, counts what was read when it does not, and says so. On
> the way a worse hole came up: a text that says `@/some/file` made the `claude` program send that file along.

## What + why
- **The guess is deleted.** Each of D-242 to D-244 closed what the last review had found, and each next review found more.
  A count of what was read needs no rule about what runs, and a name cannot fool it.
- **"Read whole" compares the text, not the line numbers,** in `own review` too. The Read tool may cut a long line, and a
  script of one long line could keep its end from the reviewer.
- **The attachment.** A prompt with a whole package in it was sent to a server on the same machine to see what the CLI
  makes of it. The request held a file from the home directory that the text had named with an @. The switch turns it
  off, and each run asks the installed `claude` first.

## Results
- claude-fable-5-2 with this code, one call a package: 10 of 10 malicious packages from Datadog's dataset flagged, 8 of them
  because the model's safeguards stopped the call; 0 of 10 well-known harmless packages. 3 of these 10 were read completely.

## Assumptions + risks
- **Assumed:** a model that has a text reads it. **Would break if:** a package buries its code in 200 KB of noise; the
  output still says that all files were read.
- **Assumed:** `claude` treats a prompt the same way when its API is a server on this machine.

## Open questions
None.
