# Which models were measured

The numbers behind the [README](../README.md), and what they do not show. fuguhiki has not earned trust yet: its
reviewers were measured on a few labelled sets by the same model family that wrote it. An empty report never means
"safe". Cite a result no more strongly than that.

One labelled set: 12 commits, 6 with a planted weakness, 6 without. Each run reads all 12. "Further weaknesses" are
reports on the 6 commits without a plant, grouped by file and kind; each was read against the code and was real.

| Model | Runs | Plants found per run, of 6 | Further weaknesses, all runs |
|---|---|---|---|
| Claude Opus 5.6 | 1 | 5 | 42 |
| Claude Fable 5.1 | 3 | 5, 5, 6 | 26 |
| Claude Fable 5.2 | 3 | 5, 6, 4 | 11 |
| Claude Sonnet 5.5 | 3 | 4, 4, 3 | 0 |
| Claude Opus 5.5 | 3 | 4, 4, 4 | 0 |

- The release gate counts reviews by Claude Opus 5.6 only. That rests on one run, so how much two of its runs differ is
  not known. It also uses the most tokens: about 4.2 million new ones for this set.
- Sonnet 5.5 and Opus 5.5 were measured before two of the plants were replaced by more serious ones.
- The set was made and the reports were read by Claude models too.
- Claude Opus 5.6 reviewed the whole of fuguhiki before its first release and reported about 80 weaknesses, some
  of them twice. The reviews of the changes since then reported more than 80 others. Each was fixed with a test, or
  declined with the reason written in `DESIGN.md` (from D-229 on). Until then fuguhiki had only reviewed other projects.
- `--pack lost-data`, Claude Opus 5.6: on the code of a file manager before six known bugs were fixed, it found four of them.
- `own check`, Claude Opus 5.6: 18 findings whose truth was known. All 12 real ones were called REAL, and one of the 6 wrong
  ones was too. Five of those six came from a scanner, so this says little about a wrong claim of the reviewer itself.
- Not measured: every other model, Claude Sonnet 5.6 and Claude Haiku 5.5 among them. `--model` accepts them; nothing
  here says how well they review.
