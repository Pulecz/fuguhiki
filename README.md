# fuguhiki

![A pufferfish above a knife](docs/logo.svg)

**Looks for security problems in code that an AI agent wrote.**

Rules: [llm_slop_rules](https://github.com/Pulecz/llm_slop_rules) | Security: **fuguhiki** |
Known mistakes: [llm_lessons_learned](https://github.com/Pulecz/llm_lessons_learned) |
Measuring: [bench_kit](https://github.com/Pulecz/bench_kit)

Made with them: [blik](https://github.com/Pulecz/blik), a viewer for pictures and videos |
[vodlore](https://github.com/Pulecz/vodlore), a website from a streamer's videos |
[stream_ride](https://github.com/Pulecz/stream_ride), a small game

Mirror: [git.pulec.foo](https://git.pulec.foo/fuguhiki)

It was vibecoded: pulec had it written by Claude Opus 5.6, Claude Opus 5.5 and Claude Opus 4.8, following
llm_slop_rules. No human wrote it line by line. Treat it as potentially dangerous: it may contain hallucinated code.

## What it does
An agent says its code is tested and works. fuguhiki takes a second look. First it runs seven scanners over the project:
for leaked passwords, for libraries with known holes, for mistakes in scripts. Then, if you want, another Claude reads
the code in a sandbox and is not told what the first one claimed. You get a list: which file, which line, what is wrong,
how bad it is.

It can also read a stranger's pull request before you run it. The list stays on your PC; the code goes to Claude only
when you start a review.

This made-up project greets every new issue with a workflow, and whoever opens an issue can run a command there by its
title. The scanners find that without any model (both outputs shortened):
```
$ fuguhiki own floor --profile site
  gitleaks 8.30.1-1: ran; 0 reported, 0 stored
  zizmor 1.33.1-1: ran; 3 reported, 1 stored
  actionlint 1.7.12-1: ran; 1 reported, 1 stored
$ fuguhiki own show --profile site
site: 2 open (HIGH 1, MEDIUM 1) in 1 kind(s)
  .github/workflows/greet.yml
    54c010023f70bee1 HIGH     template-injection at line 10: name: Say hello run: | echo "New issue: ${{ github.event...
    9113938fdf7b5a5c MEDIUM   expression at line 11: "github.event.issue.title" is potentially untrusted. avoid using it...
```
What the second part does is shown in [one real look, from the report to the repair](docs/in-practice.md).

## Start
Arch Linux only. **There is no package yet:** `fuguhiki` comes to the AUR later, and anything of that name there before
it is not this project's. Run it from a checkout:
```
git clone https://github.com/Pulecz/fuguhiki.git && cd fuguhiki
pacman -S --needed python git bubblewrap gitleaks osv-scanner shellcheck zizmor actionlint eslint deno cargo-fuzz
install -Dm600 contrib/profile.toml.example ~/.local/state/fuguhiki/own/profiles/example.toml   # then set `repo` in it
python -m fuguhiki own floor --profile example    # the scanners; no model is called
python -m fuguhiki own show --profile example     # the list
```
The second part, `own review`, needs the `claude` command line from the AUR's `claude-code` package, logged in to a
Claude subscription. It uses many tokens; `--plan` says how many before anything is sent. [docs/using.md](docs/using.md)
has the rest.

## What it does not do
- **It does not say that code is safe.** An empty list means that nothing was found, no more. It has not earned trust
  yet: its reviewers were tried on a few sets only, made by the same family of models
  ([docs/measured.md](docs/measured.md)).
- **It does not run the code it reads** outside a sandbox, and it never merges or pushes anything.
- **It does not let a model overrule a scanner's rule,** and it never shows the reviewer what the author claimed.
- **It does not start by itself.** Every review is started by hand.

## Why not ...
Open tools that do part of this, from a survey of 2026-10-23; none was installed or run for it. Each by its own
description:
- [claude-code-security-review](https://github.com/anthropics/claude-code-security-review): Claude reviews a pull
  request's changed files, then a second pass drops likely false positives; for trusted pull requests only.
- [Vulnhuntr](https://github.com/protectai/vulnhuntr): Claude follows user input through a Python repository's call
  chain, its harness fetching each function the model asks for.
- [GuardDog](https://github.com/DataDog/guarddog): heuristics for malicious PyPI, npm and Go packages, no LLM.
- [aur-sleuth](https://github.com/mgalgs/aur-sleuth): an LLM reviews an AUR package's files before makepkg; upstream
  sources are out of its scope.

Here, differently: a flag from a deterministic rule that no model verdict can clear, a reviewer that never sees the
author's claims and runs in a sandbox, and a release stamp another tool can verify.

## More
- [docs/using.md](docs/using.md): every command, a stranger's changes, new npm and PyPI packages, and why only Arch
  Linux.
- [docs/measured.md](docs/measured.md): which models found how much, and what those numbers do not show.
- `DESIGN.md` has the design and its decisions, `JOURNAL.md` what changed and why.

## Feedback
Tell us where it misses something or gets in the way, or send a change: https://github.com/Pulecz/fuguhiki/issues.
`CONTRIBUTING.md` says what helps; no response time is promised. A security problem in fuguhiki itself goes there too,
but privately, as `SECURITY.md` says.

## Licence
GPL-3.0-or-later (`LICENSE`). The logo was drawn by Recraft, a program that makes pictures.
