# 0020 - fuguhiki 0.5.15: large projects, a second look, and a submodule that hid

- **Date:** 2026-12-25
- **Commits:** this commit
- **Tier:** 2
- **Decisions:** D-254 to D-257, D-260 to D-267, D-270, D-271

> Plain English. This is three days of work in the private lab, copied at once. fuguhiki can read a project that is too large
> for one run, go on with a run that broke off, and stop at a limit. It can ask how code loses a user's data. And it closes
> three weaknesses of its own that the review of the last commits here found.

## What + why
- **The three weaknesses.** Two are one fault: a project could tell git to say nothing about a submodule, and then neither the
  reviewer nor `own stamp verify` saw that it had been led to other code. The third: `own stamp verify` did not look whether
  git had failed, and took no answer for "nothing changed".
- **Large projects.** Reads of named files, a limit, a way to go on, and a gate that adds the parts up file by file. A range
  from one history to another counted as a review of everything before it; it counts only when the old history was read.
- **What to do with findings.** `own show` prints them, `own check` has them judged by a second call, `own letter` lists them
  for whoever repairs them.
- **Other questions.** `--pack lost-data`, and checklists for a collection of lessons and for a distribution's tools.

## Results
- `make test`: 767 tests here, all passing.
- What was measured of `lost-data` and `own check` stands in `README.md` and in D-262 and D-267.

## Assumptions + risks
- **Assumed:** git's option `--ignore-submodules=none` wins over every setting of the project and of the user. Tests build
  such a project and would fail if a later git changed that.

## Open questions
None.
