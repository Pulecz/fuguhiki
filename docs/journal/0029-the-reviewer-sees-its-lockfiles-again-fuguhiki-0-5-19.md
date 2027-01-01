# 0029 - The reviewer sees its lockfiles again, and a stamp names what waits, fuguhiki 0.5.19

- **Date:** 2027-01-01
- **Commits:** this commit
- **Tier:** 2
- **Decisions:** D-301, D-302

> Plain English. 0.5.18 made the scanner see more kinds of lockfile, and by the same change the reviewer saw fewer. fuguhiki's
> read of its own version found that. The reviewer sees them again. And a release stamp can now say which small findings
> wait for the next version.

## What + why
- **One list, two meanings.** The list of the lockfiles that osv-scanner gets was also the list of what the reviewer is not
  shown. 0.5.18 made it longer for the scanner. So `bun.lock`, `pdm.lock`, `pylock.toml` and `gems.locked` were hidden from the
  reviewer, and nothing else looks at where their packages come from. The reviewer has a list of its own now, and it holds only
  the lockfiles that the commit hook checks package by package. `yarn.lock`, `poetry.lock` and others are shown too.
- **A link is no old lockfile.** git keeps a link as a small file with its target's name in it. Where the version before the
  change was a link, that name was parsed as a lockfile, and a package in it counted as known already. Now it counts as empty.
  The commit hook and the added-package reader both had this. A `uv.lock` that is a link beside a changed `pyproject.toml`
  holds no names either.
- **A name is text of a stranger.** `own floor` printed the name of a lockfile that it does not know. Now it prints "another
  kind of lockfile" and how many.
- **A stamp names what waits.** `own stamp --waits ID TEXT` writes a comment line above `mac`. The mac covers it, and an older
  fuguhiki still verifies the stamp.

Ruled out: to keep the one list and take the four kinds out again. Then the scanner would lose them.

## Results
- `make test` and `make docs-check` pass. Six of the seven new tests were seen failing first.

## Assumptions + risks
- **Assumed:** a project whose `Cargo.lock`, `uv.lock` or `package-lock.json` is left out of a review has the commit hook.
  **Would break if:** it has none; then the scanner and `own review --packages` are all that looks at the file.

## Open questions
None.
