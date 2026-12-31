![fuguhiki: a knife and a pufferfish](docs/logo.svg)

# fuguhiki

A security second look at code that LLM coding sessions wrote and called "tested and working". It runs the scanners
a coding session never runs by itself, then a separate `claude -p` reviewer that is never shown the author's claims,
and keeps every finding in a private store on your machine. It also reviews changes in projects you do not control.

It was vibecoded: pulec had it written by Claude Opus 5.6, Claude Opus 5.5 and Claude Opus 4.8, following
[llm_slop_rules](https://github.com/Pulecz/llm_slop_rules). No human wrote it line by line. Treat it as potentially
dangerous: it may contain hallucinated code.

**It has not earned trust yet.** Its reviewers were measured on a few labelled sets by the same model family that wrote
it. An empty report never means "safe". Cite a result no more strongly than that.

## What you get
A list of what is wrong, with the place. This made-up project greets every new issue with a workflow, and whoever opens an issue
can run a command there by its title. The scanners need no model for that (both outputs shortened):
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
`own review` is the second half: a model reads the code for what no scanner knows. It uses tokens, and `--plan` says how many
first. [One such look, from the report to the repair](docs/in-practice.md): what it found in llm_slop_rules, what it cost, and
what it does not show.

## Start
Run it from a checkout. **There is no package yet:** `fuguhiki` comes to the AUR with the first tagged version, and anything of
that name there before it is not this project's.
```
git clone https://github.com/Pulecz/fuguhiki.git && cd fuguhiki
pacman -S --needed python git bubblewrap gitleaks osv-scanner shellcheck zizmor actionlint eslint deno cargo-fuzz
python -m fuguhiki --help
```
- `shellcheck-bin` from the AUR can stand in for `shellcheck`, without its Haskell libraries.
- `cargo-fuzz` is needed only for `own fuzz`.
- The reviewer needs the `claude` command line from the AUR's `claude-code` package, logged in to a Claude
  subscription. The sandbox binds that package's `/opt/claude-code`, so the native installer's copy under
  `~/.local` is not seen.
- API-key billing is off unless `~/.config/fuguhiki/billing.toml` turns it on (`contrib/billing.toml.example`).

A project is described by a profile. From a checkout, with the name `example`:
```
install -Dm600 contrib/profile.toml.example ~/.local/state/fuguhiki/own/profiles/example.toml   # then set `repo` in it
python -m fuguhiki own floor --profile example    # the scanners; no model is called
python -m fuguhiki own show --profile example
```
`python -m fuguhiki own --help` lists the rest. The package will bring the scanners, the command `fuguhiki` and that template,
as `/usr/share/fuguhiki/profile.toml.example`.

## What it never does
- It never runs the code it audits outside a sandbox: upstream and fork code is read as data, never built or run.
- It never merges or pushes anything.
- It never lets a model's verdict clear a flag that a deterministic rule raised.
- It never shows the reviewer the author's "tests pass" claims: no CLAUDE.md, DESIGN, journal or commit message.
- It never lets audited text attach a file. The `claude` command line adds a file to its request when a prompt names it
  with an @; fuguhiki switches that off, and before the first call of each run it checks, without a model call, that the
  installed `claude` obeys.
- It never calls a model on a timer. Every review is started by hand, and `--plan` shows its size in tokens
  first, calling nothing.

## Platforms
Arch Linux only. The code assumes Arch, not only the docs:
- every scanner runs from `/usr/bin`, so a copy elsewhere cannot stand in for it;
- versions are read from pacman;
- the sandbox mirrors Arch's filesystem and the AUR's Claude Code package.

Elsewhere:
- **Other Linux distributions** are not supported yet. Debian, Ubuntu and Fedora package none of osv-scanner,
  zizmor, actionlint, deno and cargo-fuzz.
- **macOS, FreeBSD and native Windows** are not supported. They have no bubblewrap, so there is no sandbox, and
  without the sandbox there is no review.
- **WSL 2 running Arch** is untested.

`RESEARCH_platforms.md` lists every dependency per platform, with its version as of 2026-12-17.

## Two modes
- **Your own projects.** `own floor` runs the scanners (gitleaks, osv-scanner, shellcheck, zizmor, actionlint,
  eslint, deno lint) over a project at a commit. `own review` runs the sandboxed reviewer over a commit range or the
  whole tree, `own fuzz` runs a project's cargo-fuzz targets, and `own fast` is a pre-commit pass. `own gate` and
  `own stamp` say whether a release may go out and write a stamp a release check can verify.
  - A large project can be read in parts (`--files`). `--limit` stops a run between two calls, before it uses more tokens
    than you allow, and `--resume` goes on with it later.
  - `own show` prints the open findings, `own check` lets a second call judge them, and `own letter` lists them in a letter
    to whoever repairs them.
  - `--pack lost-data` asks another question: how does this code lose a user's data with nobody attacking?
- **Changes you did not write.** `audit` reviews an upstream commit range behind a deterministic prefilter and
  writes a draft report. `pr` reviews a stranger's pull request in fuguhiki's own mirror before anyone reads or runs
  it.

### New dependencies
`own review --packages` reads each npm or PyPI package that a commit range adds to a lockfile. It is read as data in the
sandbox; nothing of it is installed or run.
- **What it says:** how many of the package's files were read whole, in part and not at all. It never says that a package
  is safe. It exits 0 only when every file was read and nothing was found, 3 when something was left unread, 1 for a flag
  or a package that was not read at all.
- **How much is read:** the model gets the whole text of a package of up to 200 KB. A larger one it reads with read-only
  tools and seldom to the end. Nobody looks into compiled files; they are counted.
- **Measured** on 2026-12-22 with Claude Fable 5.2, one call a package: 10 of 10 malicious packages from Datadog's dataset
  were flagged, and 0 of 10 well-known harmless ones. In 8 of the 10 the model's own safeguards stopped the call,
  which counts as a flag. Those samples are small and hide little. An earlier version missed one of three malicious
  packages that were live on npm and PyPI.
- **Not covered:** Rust crates and Go modules (named in the output), and every other registry.

In the own mode, findings, raw model output and run logs stay in `~/.local/state/fuguhiki/own/`. The terminal shows
statuses, counts and finding ids; only `own show` prints what a finding says. The other mode writes its report where
`--out` says.

## Which models were measured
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

## Why not ...
Open tools that do part of this, from a survey of 2026-10-23; none was installed or run for it. Each by its own
description:
- [claude-code-security-review](https://github.com/anthropics/claude-code-security-review): Claude reviews a pull
  request's changed files, then a second pass drops likely false positives; for trusted pull requests only.
- [Vulnhuntr](https://github.com/protectai/vulnhuntr): Claude follows user input through a Python repository's call
  chain, its harness fetching each function the model asks for.
- [GuardDog](https://github.com/DataDog/guarddog): heuristics for malicious PyPI, npm and Go packages, no LLM.
- [aur-sleuth](https://github.com/mgalgs/aur-sleuth): an LLM reviews an AUR package's files before makepkg;
  upstream sources are out of its scope.

Here, differently: a flag from a deterministic rule that no model verdict can clear, a reviewer that never sees the
author's claims and runs in a sandbox, and a release stamp another tool can verify.

## Related projects
| project | what it is for |
|---|---|
| [llm_slop_rules](https://github.com/Pulecz/llm_slop_rules) | rules and checks for building software with a coding agent |
| [llm_lessons_learned](https://github.com/Pulecz/llm_lessons_learned) | what coding agents got wrong, in eight kinds of code |
| [bench_kit](https://github.com/Pulecz/bench_kit) | benchmarks of Linux desktop programs, from the outside |
| [vodlore](https://github.com/Pulecz/vodlore) | a searchable website made from a streamer's YouTube archive |
| [blik](https://github.com/Pulecz/blik) | a fast viewer and sorter for pictures and videos, driven by the keyboard |
| [stream_ride](https://github.com/Pulecz/stream_ride) | a small browser game: ride a bicycle and film it, both at once |

All of them follow llm_slop_rules, and its hook can run `own fast` before each commit.

## Details
`DESIGN.md` holds the design and the decisions behind it, and `JOURNAL.md` what changed and why. Each command's
`--help` lists its options.

## Feedback
Tell us where it misses something or gets in the way, or send a change:
https://github.com/Pulecz/fuguhiki/issues. `CONTRIBUTING.md` says what helps; no response time is promised. A security
problem in fuguhiki itself goes there too, but privately, as `SECURITY.md` says.

## License
GPL-3.0-or-later (`LICENSE`).
