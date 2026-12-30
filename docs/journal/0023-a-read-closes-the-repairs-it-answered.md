# 0023 - fuguhiki 0.5.16: a read closes the repairs it answered

- **Date:** 2026-12-30
- **Commits:** this commit
- **Tier:** 2
- **Decisions:** D-274, D-275, D-279, D-285, D-287, D-289, D-292, D-293

> Plain English. Five days of work in the private lab, copied at once. When a finding was repaired, somebody had to close it by
> hand; now the next review does that itself, by rules that keep a finding open when in doubt. A large project can be read
> further from where the last read stopped, and two runs can no longer spend tokens at the same time.

## What + why
- **Repairs.** `own mark --fixed-in` writes down which commit repairs a finding. `own review` closes it at its end when it was
  shown the file and did not report it again, and `own settle` does so for older runs. A HIGH finding is only named: a reviewer
  that says nothing is weaker evidence than a person who looked.
- **What is left to read.** `own review --unread` reads each file from the point where it was last read. Before, one range had
  to cover all of them, with much that had been read since.
- **What it costs.** The price that `--plan` says holds more often, a limit counts the whole run, and a second run is refused
  while one is at work.
- **The standard's scripts** are those of 2.43.0. The copies before had weaknesses that its own review found.

## Results
- `make test`: 824 tests here, all passing.
- What was measured of the prices stands in D-285.

## Assumptions + risks
- **Assumed:** a reviewer that is shown a repaired file and stays silent has looked at the repair. That is why a HIGH finding is
  not closed by it.

## Open questions
None.
