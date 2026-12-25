# Contributing to fuguhiki

fuguhiki was vibecoded: pulec had it written by LLMs (see the README's first block). pulec and the models are the whole
team, and every session costs money. Read this before you open anything.

## Expectations
- No response time is promised; an issue may wait weeks, and a PR may be closed unreviewed. Nothing here is a support
  contract.
- Replies are pulec's own words: an LLM drafts and checks the facts, pulec writes the final.
- Every outside PR first goes through fuguhiki's own `pr` command: fixed rules and a sandboxed reviewer, and none of them
  runs its code. Only then does a coding session read it or anyone build it.
- Supported: Arch Linux. Other platforms only where `DESIGN.md` has a decision for them.

## Issues
- Report on GitHub: https://github.com/Pulecz/fuguhiki/issues. Send a change as a pull request there.
- The most useful one: a weakness that fuguhiki missed, or an alarm that was none. Say which command and model you used, what
  it said and what is true. Send no details of a weakness that somebody has not fixed yet.
- One problem per issue: what you did, what happened, what you expected, the version (`pacman -Q fuguhiki`, or `git log -1
  --format=%h` in your clone), your Arch version, and `claude --version`.
- Written with an LLM? Say so, and check that it is true before you send it.
- A security problem in fuguhiki never goes into a public issue: `SECURITY.md` names the private form.
- Before a PR, claim the issue ("working on this"); one PR per issue.

## Pull requests: the baseline for everyone, human or agent
A PR is merged as written only when it has all of these:
1. Tests: `make test` passes, new logic comes with tests, and the PR names the tests run.
2. Measurements: a claim about what is found, or about speed or memory, shows the numbers before and after.
3. How it was tested: what you tried by hand, on which Arch and hardware.
4. The issue: `Fixes #NN`, and why this fix.
5. Origin and licence: your own work or the source named, compatible with GPL-3.0-or-later; every commit signed off (`git
   commit -s`, the Developer Certificate of Origin).

Quality decides, not who wrote it. If another PR for the same issue does better, yours is linked to it and you may add
commits there. Nothing is merged automatically.

The code is written in a private lab repo and copied here (`DESIGN.md`, D-225), so a merged change goes into the lab as well and
comes back with the next copy.

## Working with an LLM or a coding agent
Your agent follows llm_slop_rules, like pulec's own sessions: point it at `AGENTS.md`.
On top of the baseline: `Reasoning:` and `Tier:` in commit bodies, a journal entry for tier 2 and up, and a
`Co-Authored-By:` trailer naming the model. It proposes decisions in the PR text; pulec rules them.

## Carrying it on in a fork
fuguhiki is GPL-3.0-or-later, so your fork stays free. `CLAUDE.md`, `DESIGN.md` and the journals tell your agent why every
part is the way it is. Put your own name in the credit and keep the first block's warning.

## Credit
Merged contributors are named in the README's first block (up to three) or in `AUTHORS`, read from the commit authors and the
`Co-Authored-By` trailers, with how they worked: by hand, or with which model.
