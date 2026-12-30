# 0025 - The scripts of llm_slop_rules 2.43.2

- **Date:** 2026-12-30
- **Commits:** this commit
- **Tier:** 1
- **Decisions:** none new

> Plain English. Two scripts here come from llm_slop_rules, the rules this project is built by. fuguhiki read their last two
> versions and found weaknesses in them. These are the repaired ones.

## What + why
`scripts/check-standard.sh` reads the documents before each commit, and `scripts/commit-msg.sh` reads the message. A
`.gitattributes` file or a single zero byte could hide a text from them, since git and grep take such a file for a binary one.
A line break in a file's name could begin a line that looks like theirs. Both are repaired. Nothing of fuguhiki itself changed.

## Results
- `make test` and `make docs-check` pass.

## Assumptions + risks
- **Assumed:** a file of code or markdown with a zero byte in it is a mistake or a trick. **Would break if:** a fixture needs
  one; then `[checks] skip` in `standard.toml` names it.

## Open questions
None.
