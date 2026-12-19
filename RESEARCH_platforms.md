# RESEARCH: platforms - where fuguhiki's dependencies come from, and what ties it to Arch

Status: FROZEN (findings only; the verdict is D-221, rule 7). Written 2026-12-17 for T-131.
Sources: fuguhiki's code as of that date (version 0.5.13); repology.org's API, GitHub's latest-release API and
Claude Code's setup page (`https://code.claude.com/docs/en/setup.md`), all read 2026-12-17 by a one-off script.
The model is llm_vibecoding_standard's own `RESEARCH_platforms.md` (its T-035, D-029). D-nnn ids name the
decisions behind fuguhiki's design.

## Epistemic tags
**[Measured]** run on this machine on the date above; **[Documented]** read from a source named in the line;
**[Speculation]** otherwise.

## 1. What fuguhiki calls, and how it finds it [Documented: the code]
| dependency | used by | how it is found |
|---|---|---|
| python | everything | the unversioned `python` (`tests/test_interpreter_name.py`) |
| git | both modes | by name; commits are printed through `gitrange.py` only |
| Claude Code (`claude`) | the reviewer | by name on the child's PATH; inside the sandbox only `/usr`, `/etc`, `/opt/claude-code` and `/run/systemd/resolve` are bound (`sandbox.READ_ONLY`) |
| bubblewrap | the reviewer, `own fuzz`, the floor's eslint and deno lint | `/usr/bin/bwrap` (`sandbox.BWRAP`; D-058, D-210) |
| gitleaks, osv-scanner, zizmor, actionlint, shellcheck | the floor; gitleaks and shellcheck also the fast pass | `/usr/bin/<tool>` (`floor.BIN`) |
| deno, eslint | the floor, inside the sandbox | `/usr/bin` |
| cargo-fuzz, with Rust | `own fuzz`, inside the sandbox | `/usr/bin`, with `RUSTC_BOOTSTRAP=1` on a stable Rust (D-121) |
| pacman | every tool's version in the record | `pacman -Q <package>` (`floor.pacman_version`); a failure reads `unknown` |

- **`/usr/bin` only, on purpose.** DESIGN 11: every tool runs by its absolute `/usr/bin` path, so a cargo- or
  pip-installed copy in the owner's home cannot shadow it. A tool installed under `/usr/local/bin` or the home
  reads as not installed, and the check is recorded as failed (`floor.py`: "cannot start ...: not installed").
- **The sandbox's filesystem is Arch's.** It symlinks `/bin` and `/sbin` to `usr/bin`, and `/lib` and `/lib64` to
  `usr/lib` (`sandbox.py`, the build sandbox). It binds `/opt/claude-code`, where the AUR's `claude-code` package
  keeps the program; `/usr/bin/claude` is a 110-byte launcher into it (`pacman -Qo /usr/bin/claude`, `ls -la`,
  [Measured]).
- **`systemd-analyze`** is named in D-078 (DESIGN 11's table, "system units"), but no code calls it (`git grep`,
  [Measured]). It is not a dependency today.

## 2. Package names and versions elsewhere [Documented: repology.org, 2026-12-17]
Arch is Arch's official repositories unless marked AUR. "-" means repology lists no package there.

| dependency | Arch | Debian 13 | Ubuntu 24.04 | Fedora 45 | Alpine 3.25 | openSUSE TW | FreeBSD | Homebrew | Windows |
|---|---|---|---|---|---|---|---|---|---|
| python | 3.14.10 | 3.13.5 | 3.12.3 | 3.14.10 | 3.14.11 | 3.15.3 | 3.15.3 | 3.15.3 | scoop, choco 3.15.3 |
| git | 2.56.1 | 2.47.3 | 2.43.0 | 2.56.1 | 2.56.1 | 2.56.1 | 2.56.1 | 2.56.1 | - |
| claude-code | AUR 2.1.351 | - | - | - | - | - | 2.1.337 | - | scoop 2.1.351, choco 2.1.332 |
| bubblewrap | 0.13.1 | 0.12.0 | 0.9.0 | 0.13.1 | 0.13.1 | 0.13.1 | - | 0.13.1 | - |
| gitleaks | 8.30.1 | 8.16.0 | 8.16.0 | 8.30.1 | - | 8.30.1 | 8.30.1 | 8.30.1 | scoop, choco 8.30.1 |
| osv-scanner | 2.7.1 | - | - | - | 2.7.0 | 2.7.1 | 2.7.0 | 2.7.1 | scoop 2.8.0, choco 1.6.2 |
| shellcheck | 0.12.0; AUR `shellcheck-bin` 0.12.0 | 0.10.0 | 0.9.0 | `ShellCheck` 0.11.0 | 0.11.0 | `ShellCheck` 0.12.0 | `hs-ShellCheck` 0.11.0 | 0.12.0 | scoop 0.12.0, choco 0.9.0 |
| zizmor | 1.33.1 | - | - | - | 1.27.0 | 1.33.1 | 1.33.1 | 1.33.1 | scoop 1.33.1 |
| actionlint | 1.7.12 | - | - | - | 1.7.12 | - | - | 1.7.12 | choco 1.7.12 |
| deno | 2.9.9 | - | - | - | 2.9.8 | - | 2.9.8 | 2.9.9 | scoop, choco 2.9.9 |
| eslint | 10.17.0 | 6.4.0 | 6.4.0 | - | - | - | - | 10.17.0 | - |
| cargo-fuzz | 0.13.2 | - | - | - | - | - | - | 0.13.2 | - |

- repology's `homebrew` repository also holds Linux-only formulae: it lists `bubblewrap` and `systemd` there.
  bubblewrap builds on Linux namespaces (`sandbox.py`'s docstring: "every namespace unshared"), so that entry is
  for Homebrew on Linux [Speculation: the formula was not read].
- winget: repology listed none of the twelve.
- **Claude Code's own channels** (its setup page): a native installer (`curl -fsSL https://claude.ai/install.sh |
  bash`) for macOS, Linux and WSL, which places the launcher at `~/.local/bin/claude`, a symlink into
  `~/.local/share/claude/versions/`; signed apt, dnf and apk repositories for Debian, Ubuntu, Fedora, RHEL and
  Alpine; Homebrew casks; WinGet. Supported systems: macOS 13+, Windows 10 1809+ or Server 2019+, Ubuntu 20.04+,
  Debian 10+, Alpine 3.19+. Where the apt, dnf and apk packages place the program is not on that page.
- **Upstream binaries** (GitHub's latest release, the OS words in its asset names): gitleaks 8.30.1 (Linux, macOS,
  Windows); osv-scanner 2.8.0 (Linux, macOS, Windows); shellcheck 0.12.0 (Linux, macOS); zizmor 1.33.1 (Linux,
  macOS, Windows); actionlint 1.7.12 (Linux, macOS, FreeBSD, Windows); deno 2.9.9 (Linux, macOS, Windows);
  cargo-fuzz 0.13.2 (Linux, macOS, Windows). bubblewrap and eslint publish no binaries there (eslint is an npm
  package).

## 3. What each platform lacks today
- **Debian 13 and Ubuntu 24.04:** no osv-scanner, zizmor, actionlint, deno or cargo-fuzz package; eslint 6.4.0 is
  four majors behind Arch's 10.17.0 and, by its age, older than the `--no-config-lookup` flag the floor passes
  (D-133) [Speculation: not run]; Claude Code from
  Anthropic's apt repository. Upstream binaries exist for the missing tools, but placed by hand under `/usr/local/bin`
  they read as not installed (section 1), and under `/usr/bin` they sit outside the package manager.
- **Fedora 45:** the same gaps as Debian, and no eslint.
- **Alpine 3.25:** no gitleaks, eslint or cargo-fuzz; musl.
- **openSUSE Tumbleweed:** no actionlint, deno, eslint or cargo-fuzz.
- **Every Linux but Arch:**
  - versions read `unknown`, because there is no pacman;
  - the build sandbox's `/lib64` points at `usr/lib`. On Debian and Fedora the dynamic loader is not there, so a
    program in that sandbox would not start [Speculation: not run];
  - the reviewer's sandbox binds `/opt/claude-code`, a path only the AUR package creates. bwrap's `--ro-bind`
    fails on a missing source [Speculation: not run].
- **macOS, FreeBSD and native Windows:** no bubblewrap, and so no sandbox. Without the sandbox there is no review,
  no `own fuzz`, and no eslint or deno lint (D-058). The tools there also live outside `/usr/bin`: Homebrew's
  `/opt/homebrew/bin` and FreeBSD's `/usr/local/bin` [Speculation: the usual prefixes, not read].
- **WSL 2:** a real Linux kernel, so bubblewrap can run there (Claude Code's setup page lists WSL 2 as supported for
  sandboxed command execution). With Arch inside it, section 1 holds [Speculation: not run].

## 4. Not run here
- No container run. The standard's T-035 ran its suite in Debian, Fedora and Alpine containers. This note did not:
  `/` had 15 GB free, and the ruling (D-221) supports Arch only, the platform the suite and every recorded run use.
- No Mac, FreeBSD or Windows machine was used.
