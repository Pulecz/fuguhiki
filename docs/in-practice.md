# fuguhiki in practice: one look at llm_slop_rules

This is one real run, with everything it reported and the commit that repaired each point. The project it read is
[llm_slop_rules](https://github.com/Pulecz/llm_slop_rules): shell, make, Rust and TypeScript, written by coding agents, like
fuguhiki itself. It was public with these faults for a few hours.

## The run
| | |
|---|---|
| Date | 2026-12-30 |
| What it read | [the changes from 2.43.1 to 2.43.2](https://github.com/Pulecz/llm_slop_rules/compare/c3f1ac8...a487316): 29 files, 594 new lines, and the code they are called from |
| Model | Claude Opus 5.6, 3 calls, 478,457 new tokens |
| What the free scanners found | nothing new |
| What the model reported | 9 points. Read against the code, all 9 were true, and they came down to 7 causes: 1 MEDIUM, 6 LOW |

The version it read was itself a repair of what the look before had found.

## The worst one, as the tool printed it
```
$ fuguhiki own show --profile llm_slop_rules --full
  release/scripts/release-check
    8d93051b3b1ac3a9 MEDIUM   (cd "$crate" && RUSTC_WRAPPER='' RUSTC_WORKSPACE_WRAPPER='' \
                              cargo build --release --locked --quiet --target-dir "$crate/target") >&2 || exit 2
      attacker: local process
      Attacker: another local user who can write to any folder above the checkout, for example when it lies under /tmp or a
      shared directory. Cargo merges .cargo/config.toml from the current folder and every parent [...] The project knows this
      threat: dependencies.rs sets CARGO and RUSTC explicitly 'Over what a cargo config names, in a folder above too' [...]
```
(Shortened at the marks, and the profile has the public name here.) The last sentence is what no scanner does: it found the
place where the same project had thought of the danger, and the place where it had not.

**The repair,** [8afbaf5](https://github.com/Pulecz/llm_slop_rules/commit/8afbaf5): before the build every folder above is asked
who can write to it. In a checkout below an open folder the script before the repair starts cargo, and the one after it says:
```
release-check: not built: others can write to /tmp, and cargo obeys a settings file there; move the checkout to a folder of
your own, or run this in [...] yourself: cargo build --release --locked
```

## All seven
| | What was wrong | Repaired in |
|---|---|---|
| MEDIUM | the build above: a settings file in any folder above the source could choose what runs | [8afbaf5](https://github.com/Pulecz/llm_slop_rules/commit/8afbaf5) |
| LOW | a pipe, or a link to a device, kept the check before a commit waiting for ever | [1a2b6c2](https://github.com/Pulecz/llm_slop_rules/commit/1a2b6c2) |
| LOW | a script could be written so that it went for a video, and then no check read it | [267caec](https://github.com/Pulecz/llm_slop_rules/commit/267caec) |
| LOW | a make target ran what stood in a tag's name; the repair had reached one of two copies | [583ab47](https://github.com/Pulecz/llm_slop_rules/commit/583ab47) |
| LOW | a folder that did not exist passed the question whose it is | [583ab47](https://github.com/Pulecz/llm_slop_rules/commit/583ab47) |
| LOW | "nobody else can write to this folder" forgot the group, and the folders above | [76eda33](https://github.com/Pulecz/llm_slop_rules/commit/76eda33) |
| LOW | a guard for one file did not know it under a link with another name | [cd41817](https://github.com/Pulecz/llm_slop_rules/commit/cd41817) |

Each repair has a test that fails on the code before it. One of those tests found an eighth place, which the look had not named:
[ef01ed0](https://github.com/Pulecz/llm_slop_rules/commit/ef01ed0).

## What this does not show
- **That one look is enough.** It was the seventh at this project. The six before it had reported 55, 31, 18, 12, 14 and 11 points,
  and what one of them had not seen stood there for the next.
- **That the code is clean now.** Nobody knows what the eighth look would find.
- **An independent judge.** Claude models wrote the code, found the faults, judged the reports and wrote the repairs. One of the
  seven, the pipe, had been found in reading by hand a little earlier, by a Claude session too. No human read it line by line.
- **That every report is true.** Here all nine were. In general some are not: see
  [what was measured](../README.md#which-models-were-measured).
- **A comparison.** No other tool read the same commits.
