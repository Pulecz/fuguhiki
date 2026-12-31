# Using fuguhiki

What the [README](../README.md) leaves out.

## What it needs
- `shellcheck-bin` from the AUR can stand in for `shellcheck`, without its Haskell libraries.
- `cargo-fuzz` is needed only for `own fuzz`.
- The reviewer needs the `claude` command line from the AUR's `claude-code` package, logged in to a Claude
  subscription. The sandbox binds that package's `/opt/claude-code`, so the native installer's copy under
  `~/.local` is not seen.
- API-key billing is off unless `~/.config/fuguhiki/billing.toml` turns it on (`contrib/billing.toml.example`).

`python -m fuguhiki own --help` lists every command. A package will bring the scanners, the command `fuguhiki` and the
template of a profile, as `/usr/share/fuguhiki/profile.toml.example`.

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

[RESEARCH_platforms.md](../RESEARCH_platforms.md) lists every dependency per platform, with its version as of 2026-12-17.
