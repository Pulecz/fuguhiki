# 0026 - The scripts of llm_slop_rules 2.43.6

- **Date:** 2026-12-31
- **Commits:** this commit
- **Tier:** 1
- **Decisions:** D-296

> Plain English. The script that reads the documents before each commit comes from llm_slop_rules. fuguhiki read its last four
> versions and found small weaknesses in each. These are the repaired ones. The logo stands in the middle of the page now.

## What + why
A line of a megabyte in a document could keep `scripts/check-standard.sh` busy for a long time. Now a line over 10,000 bytes in
`DESIGN.md`, `JOURNAL.md` and the like ends the run by its file and number. `standard.mk` no longer works out what somebody
wrote into the name of a file or a tag. What each version repaired stands in that project's `CHANGELOG.md`. Nothing of
fuguhiki itself changed.

The logo has an empty canvas as wide as a page, since not every site that shows a README knows HTML. The page names two more
projects.

A session pushes what it commits here (D-296).

## Results
- `make test` and `make docs-check` pass.

## Assumptions + risks
- **Assumed:** no line of a document here gets longer than 10,000 bytes. **Would break if:** a table row goes on growing; then
  the check names it.

## Open questions
None.
