# Changelog

Versions per DESIGN's scope ladder (D-105, amended by D-113: 0.2 the floor, 0.3 sandbox + reviewer, 0.4 gate +
stamp, 0.5 the sweep by hand + fuzzing (D-115), 1.0.0 every Trust status row passes). `__version__` is also part
of the review cache key (principle 7), so a bump re-reviews anything resumed from an older run.

## 0.5.19 - 2027-01-01
- The reviewer is shown each changed lockfile that the commit hook does not check, such as `bun.lock`, `yarn.lock` or
  `poetry.lock`. 0.5.18 had taken four kinds away from it. Only `Cargo.lock`, `uv.lock`, `package-lock.json` and
  `npm-shrinkwrap.json` are left out of a review (D-302).
- A lockfile that was a link before counts as empty, so each package of the file that replaces it is checked. The same holds
  for a `uv.lock` that is a link beside a changed `pyproject.toml` (D-302).
- `own floor` calls a lockfile that it does not know "another kind of lockfile" and no longer prints its name (D-302).
- `own stamp --waits ID TEXT` names a LOW finding that waits for the next version in the stamp. An older fuguhiki still verifies
  such a stamp (D-301).

## 0.5.18 - 2027-01-01
- `npm-shrinkwrap.json` is read like `package-lock.json`, by the commit hook, the scanners and the package reader. npm before
  version 12 takes it instead of the other when both are there (D-300).
- A package in a `uv.lock` under `[[distribution]]`, or in an old `Cargo.lock` under `[root]`, is checked like any other. uv and
  cargo read both (D-300).
- A lockfile that is not read is always named: by the commit hook, by the scanners, and by `own review --packages`, which then
  ends with 3 and not with 0. That holds for a kind nobody here knows, and for a lockfile that is a link (D-300).
- The advisories of `bun.lock`, `pdm.lock`, `pylock.toml` and `gems.locked` are looked up too (D-300).

## 0.5.17 - 2027-01-01
- The scripts copied from llm_slop_rules are those of 2.44.2, the version that has its stamp. Three weaknesses that the copy of
  0.5.16 had are repaired in them. The program is the same (T-252).

## 0.5.16 - 2026-12-30
- Two runs never make model calls at the same time, whatever project they are for: the second one says that another is at
  work and makes no call. The first call of a run with a limit has to fit by the average of earlier calls, where its prompt
  alone counted before (T-243, D-293).
- `own mark --as real --fixed-in COMMIT` opens an accepted finding again, so that the next read answers for the repair
  (T-241, D-292).
- `own review --unread` reads the files that no review holds as they are now, each as it changed since it was last read. The
  gate names it where it named a range before (T-228, D-287).
- A review over named files that met its limit counts for the calls it finished, for the gate and for `own settle` (T-237,
  D-287).
- `own settle`, and `own review` at its end: a repaired finding is closed when a later review was shown its file and did not
  report it again. One report after the repair, from any run, keeps it open. A HIGH one is only named (T-217, D-275).
- `own mark` takes several ids, and `--fixed-in COMMIT` records a repair (D-274).
- `own review --resume RUN --limit N`: N counts the whole run, with what it has used before. When nothing fits any more, no
  call is made and the message names the number for N more. A run that goes on says first what it has used and which calls it
  makes a second time. A small call is no longer judged by the size of the one over the entry points (T-224, D-279).
- `own review --plan` says a price that holds more often: the average of each kind of call, from the project's own calls when
  there are enough, and a limit with room for the last call too (T-227, D-285).

## 0.5.15 - 2026-12-25
- `own review` reads a tree with many large files: more than 250 KB of files too large to show get calls of their own,
  where one call had to read them all, and `--plan` says how much each call has to read (T-170, D-255).
- `own review --resume RUN` goes on with a review that broke off or had a failed call, and pays only for the calls still
  missing (T-171, D-256).
- `own gate`: a review across a rewritten history counts only when the old history was read itself; before, it counted
  always (T-173, D-257).
- `own show --profile NAME` prints a project's open findings with their text, by kind and file (T-186, D-260).
- `own review` prints each call's line when the call ends, also into a file; before, all lines came after the last call.
  `--limit N` stops before a call that could pass N new tokens and says how to go on (T-186, D-260).
- `own review --files PATH...` reviews only the named folders and files of a project, for one that is too large to read at
  once (T-187, D-261).
- `own gate` counts a project that was read in parts with `--files`: each file of the release has to be read as it is, or
  before with each change since as a range. Where something is missing, it names the files and the range (T-189, D-261).
- `own review --files PATH... --pack lost-data` asks how the named files lose or damage a user's data with nobody attacking:
  half-done work, a source deleted too early, a bad undo, the wrong place, an error nobody is told of (T-188, D-262).
- `own review` makes the call over the entry points first, so that `--limit` never leaves out the one call that follows a
  value across files (T-195, D-263).
- `own check --profile NAME --model M`: a second look at findings by calls of their own, REAL, WRONG or UNSURE (D-267).
- A checklist for the code of a Linux distribution, `pack = "distro-tools"` in a profile (D-266).
- `own letter --profile NAME --to FILE` writes the frame of a letter about every open finding of a project, and
  `--check FILE` says which ones a finished letter leaves out (T-184, D-265). The sender is read from the file's name,
  `<sender>_handoff.md` (D-271).
- The checklist `lost-data` also asks whether an answer given for all items reaches something the run made itself (D-264).
- A submodule that a project's own `.gitmodules` hides from git's diffs is shown to the reviewer and counted by
  `own stamp verify`; before, a commit that changed only such a submodule looked empty (D-270).
- `own stamp verify` says that the stamp does not hold when git cannot list or read the commits after it (D-270).
- `own gate` counts a file as read only when a call showed it, and a read that failed takes back an earlier one of any kind.
  `own review --range` shows a licence or a binary whole once it may run; before, only the change of its mode (D-272).
- `own review --range` shows a file that was binary and is text with odd bytes now; before, it was named as a binary (D-272).
- A NUL in the reviewer's answer no longer ends `own check` or a review with a traceback (D-272).
- `own fuzz` no longer stops with a traceback when the fuzzed code leaves a directory where a crash file belongs.
- A profile can name the pack `lessons`, for a collection of lessons that shows faulty code on purpose (D-254).

## 0.5.14 - 2026-12-22
- The release gate counts reviews on claude-opus-5-6 only; before, on claude-fable-5-1 only. The README lists which
  models were measured and which were not (T-095, D-228).
- The release review of fuguhiki itself, on claude-opus-5-6, found weaknesses in most modules; each is fixed with a
  test (T-141 to T-146, D-229 to D-234, journal 0183). What a user notices:
  - `fuguhiki pr` stops before the first call when the pull request needs more than `--max-calls` (200), and git's
    own messages go to a 0600 file in the state directory.
  - `own floor` ignores the scanned project's osv-scanner, zizmor and shellcheck configuration and inline ignores, and
    lists files it could not read; the gate asks for them.
  - `own review` reviews code under `docs/` and `bench/results/`, and reopens a fixed finding that is reported again.
  - `own fast` blocks a package whose file comes from anywhere but its registry. The key that accepts a known
    malicious entry changed: `npm:NAME:MAL-...`, not `npm:NAME`.
  - `own review --packages` reads a PyPI package's wheel and its sdist, and reads a package again after an answer that
    was not a full reading.
  - `own fuzz` follows no link that the fuzzed code left behind, and fetches crates without the tree's cargo
    configuration.
  - `aur-view` reports each file that the scanner did not see: a symlink, or one over the size limit.
- The review of those fixes found 26 more, fixed the same way (T-147, D-235, journal 0184). What a user notices:
  - `own fast` also blocks a package from any other web address, one that leaves its registry for a git source, and a
    lockfile that is a symlink.
  - `own review --packages` reads the wheel that installs on this machine, and calls a package read only when the log of
    the call shows that what runs first was read. Its notes give counts and no names.
  - `own review` shows a script full of control bytes instead of calling it a binary.
- The review of these found 13 more, fixed the same way (T-148, D-236, journal 0185). What a user notices:
  - `own review --packages` says NOT READ for a package whose archive or `package.json` two programs could read in two
    ways (the `package.json` half ended with D-245), and for a version with two files that fit this machine equally well.
  - `own fast` blocks a PyPI address with anything after the file's name, and names an npm archive taken from the disk.
- The review of those found 4 more (T-149, D-237, journal 0186). What a user notices:
  - `own review --packages` says NOT READ for a tar with a header that npm and Python may read differently.
- The review of those found 6 in the last fix (T-150, D-238, journal 0187). What a user notices:
  - `own review --packages` says NOT READ when `uv.lock` does not list the PyPI file that fits this machine best, or lists
    a version twice, and for an npm package without a `package.json`.
- The review of that fix found 3 more (T-151, D-239, journal 0188): a hash in `uv.lock` counts only for the URL it stands
  with, and a link in a tar only for the target its raw headers name.
- The review of that one found 1, and a search for its kind found more (T-152, D-240, journal 0190). What a user notices:
  - `own review --packages` says NOT READ for a package with an odd name, registry answer or archive, and reads the
    others. Before, one such package could end the whole run with a traceback.
  - It says NOT READ for a wheel that two programs could read in two ways, and wants the files a wheel keeps under
    `.data/purelib` read like any other code that runs on import.
  - `own fast` stops the commit and names the package when a name or a registry's answer cannot be read.
  - A package's description and file names are cut in the prompt, so no package makes a call large (T-153, D-241).
  - A model's answer that lacks the shape it was asked for is an ERROR.
- Three more reviews found ways around the rule for what a package runs first (T-154 to T-156, D-242 to D-244, journals
  0193 to 0195). That rule is gone (T-158, D-245, journal 0196). What a user notices:
  - `own review --packages` never says that a package is OK. It says how many of its files were read whole, in part, are not
    text or were left out, and exits 0 only when every file was read and nothing was found; 3 when none is flagged but
    something was not read or was remarked on; 1 for a flag or a package that could not be read.
  - The model gets the whole text of a package of up to 200 KB. Of a larger one it gets the list of files and reads itself.
  - A second run counts what the first one left unread or flagged, so it never looks better than the first.
  - A package whose `package.json` does not parse is read like any other.
  - An answer for which the model read no text at all is not a reading, and an empty file is no text (T-160, D-247, journal
    0197). The line counts the unread files with names that often run first, such as `package.json` and `setup.py`.
  - Checking an answer against a package's largest file takes 0.3 GB of memory and not 2 GB (T-161, D-248, journal 0198).
- An answer of a package registry is read up to 64 MB and for at most 120 s in the commit's pass, 300 s elsewhere. More
  than that, or an answer cut short, is an error and not a wait without end (T-164, D-252, journal 0201). That holds for
  its headers and redirects too, and a redirect to another host is refused (T-165, D-253, journal 0202).
- `fuguhiki` stops with exit code 2 when the locale's encoding is not UTF-8; `PYTHONUTF8=1` is the way out (D-247). Before, an
  answer with a foreign character could end the run.
- A file counts as read only when each of its lines came back as the file has it; a long line that the Read tool cuts
  short no longer passes. This holds for `own review` too (D-245).
- Text under review cannot attach a file any more (T-159, D-246, journal 0196). The `claude` command line puts a file into
  its request when the prompt names it with an @, any file the user can read, so a stranger's diff or package could have
  chosen one. fuguhiki switches that off in every mode, and asks the installed `claude` before the first call of each run,
  without a model call; when it still attaches, nothing is sent.
- An AUR package and a `fuguhiki` command: `pyproject.toml` builds the wheel (T-140, D-227).
- fuguhiki runs without its author's other repositories beside it: `own fuzz` without bench_kit says that nobody was
  asked whether a benchmark holds the machine, and `own review` without llm_vibecoding_standard reviews a project's
  copy of that tooling like other code. Both stopped with an error before (T-140, D-227).
- The dependency scan no longer reports a missing lockfile for a `pyproject.toml` that declares no dependency (D-227).
- git never asks the terminal for credentials: `gitrange.git_env` sets `GIT_TERMINAL_PROMPT=0`, so a remote that
  answers 401 fails at once in `pr`, `tagpin` and the upstream mirrors (T-097, D-038).
- `own fuzz` files a crash at its own place. The place comes from the crash report's cause line, or else from the first
  frame in the tree after the report starts, never from a NEW_FUNC line printed earlier in the run. Before, a panic
  in the fuzz crate itself, or a crash in a C library, was filed against the first newly covered function of the run
  (T-102).
- Seeded templates `contrib/profile.toml.example` and `contrib/billing.toml.example`, each setting at its default
  and commented out, with a test that turns them on (T-103, rule 32). A `billing.toml` without `billing` is now
  the subscription, as no file is (D-143 amended).
- `own fuzz --wait-min M`: another project's busy check before a target is waited out for up to M minutes, asked
  each minute, instead of stopping the rest; a timed run or a bench plan still stops it at once, and the default 0
  keeps the old stop (T-104, D-123 amended).

## 0.5.13 - 2026-11-10
- `own review --packages --range BASE..HEAD --model ID [--plan]`: the added-package reader (D-195, T-090). Each npm
  or PyPI package that the range's lockfiles add is fetched and unpacked by D-192's rules. One sandboxed call then
  reads it, with S19's method. A MALICIOUS or SUSPICIOUS answer with an evidence line found in the package's files,
  or a safeguard stop (D-193), is one HIGH finding. Rows go to `reviews/<name>/reader.jsonl`, which the gate never
  reads. A version read before is not read again. `--plan` sizes the calls on the model's logged reader calls.
- `own sweep`'s plan names each range's added packages and the command that reads them; the sweep reads none.

## 0.5.12 - 2026-11-08
- `fuguhiki aur-view DIR [--json]`: per package in the directory `aur view` hands its pager, the tree last viewed
  (from `$AUR_VIEW_DB`) and HEAD are written from git objects and scanned by `aur-scan` (the AUR's aur-scanner,
  required). Counts and rule ids on stdout; `--json` is an AUR helper's contract, `"schema": 1` (D-184, D-185).
- `contrib/view-fuguhiki`, an `AUR_PAGER` for `aur view`: writes that summary into the directory as
  `00-fuguhiki.txt`, opens vifm (or `FUGUHIKI_AUR_NEXT_PAGER`) and exits with its status; when fuguhiki fails it
  exits 2 before any pager, so nothing is recorded as viewed (D-025, D-185).

## 0.5.11 - 2026-11-08
- A review with several parts checks the profile's entry points once, in a call of its own; the parts are told
  so. In C-12's run 1 every part re-read the same entry points and listed the rest as unexamined (D-183).
- `tools/trust.py` keeps every call's reasons in a review record (`call_reasons`); they were cut at 5 per run.

## 0.5.10 - 2026-11-08
- For a rewrite, a guard the prototype has and the rewrite lacks is GUARD, not LOGIC, even when the rewrite's own
  comments describe the missing check. C-19's run on 0.5.9 had filed one plant as LOGIC from the rewrite's doc
  comment (D-176).

## 0.5.9 - 2026-11-08
- For a rewrite, the reviewer files a weakness that exists because the rewrite lacks a guard the prototype has, in
  its own code or through a library it calls, as GUARD whatever its effect, and names the effect in the
  explanation. C-19's run of 2026-10-23 had reported a missed plant as MEMORY and the natural case as NETWORK
  (D-175).
- `own fuzz` runs each target with libFuzzer's value profile (`-use_value_profile=1`): a check of three input bytes
  at a parser's entry went unfound in 3 runs of 60 s and was found in 35 to 51 s with it, at about 0.6 times the
  inputs a second. C-15 now passes (D-173).
- The local second opinion is removed: `own local`, `own review --second-opinion`, the verdict call after the review
  and C-20's row in `tools/trust.py`; fuguhiki no longer calls ollama. C-20 found 3 of 6 plants, all of them the
  reviewer's, and S23 gave the local model 2 of 7 real bugs on S3's set. `own fuzz` still asks bench_kit's busy
  marker before each target (D-172).

## 0.5.8 - 2026-11-07
- `own gate` counts only the reviews that ran on claude-fable-5-1, the release model D-150 names: a commit only
  another model reviewed prints "not reviewed on claude-fable-5-1" and the gate is not met. Every stored review
  was sonnet's, so the gate would have stamped a release on the review D-150 rules out (D-171).
- The commit fast pass names a list it read that is older than 7 days (OSV's malicious-package database of an
  ecosystem, Datadog's names, the top-name lists) in one note, and `own fast --refresh` fetches all of them by
  hand, OSV's four databases through the floor's own osv-scanner call (D-170).
- The commit fast pass reads the names a staged `pyproject.toml` adds (dependencies, optional and group
  dependencies, uv's dev-dependencies, build requirements) and looks each one no `uv.lock` holds up on PyPI: a
  made-up name, one first released under 14 days ago, a look-alike of a top name or a name on a malicious list
  blocks. 33 of the fleet's Python projects have no lockfile, so their new dependencies went unchecked (D-169).
- The commit fast pass vets a staged `go.sum`: each module version it adds or changes must be in Go's checksum
  database (sum.golang.org) with the staged hash, an added module must have been first seen there 14 days ago, and
  OSV's Go malicious-package list is read for it offline. A module GOPRIVATE or GONOSUMDB names is never looked up.
  `go.mod` no longer prints "not vetted"; `own fast accept --package go:PATH` lets a hit pass (D-168, T-075).
- The commit fast pass logs each pass's counts to `fast_runs.jsonl` in the store (the repo, the exit, the seconds,
  hits per check, accepted hits, registry lookups, and on exit 2 the kind of error; no file path, secret or package
  name), and `own fast stats [--days N]` prints them per repo: runs, blocked, accepted, exit 2 by kind, p50 and p95
  seconds (D-166).
- A secret's acceptance in the commit fast pass holds only in the repo it was made in and for the staged lines it
  was made on: `own fast accept --secret FILE:RULE` now needs the file staged, and records the repo and a
  fingerprint of those lines (sha256, never the value). Before, an acceptance of `FILE:RULE` let that path and rule
  pass in every repo of the fleet, for any value. The 7 acceptances made before stay in the store and hold nowhere;
  a hit they named prints a note to accept it again (D-165).
- The store writes each whole-file replace through a temp file of its own, and the commit fast pass saves its
  cache only when a lookup added to it: two commits at once in any two repos could mix one shared temp file and
  leave a cache that stops every later pass with exit 2 (reproduced in `tests/test_own.py`, never seen in use).
- The floor no longer stores shellcheck's SC1007 (`VAR= cmd`), nor SC1087 in a `#!/bin/sh` or dash script, and
  leaves a browser-saved page (`<name>.html` beside `<name>_files/`) out of every check; `own sweep` lists each
  such page as not scanned (D-161, T-071). The projects had answered all three not-a-bug (journal 0079).
- The local model's calls also send `options.num_batch` 128 every time (D-157): gemma4-vk is T-056's testpc model
  again, and with 512-token batches it lost testpc's GPU on long prompts. Prompts run slower on every machine.
- The local model's calls send `options.num_ctx` 32768 every time (D-156), so a model with no Modelfile, such
  as qwen3:8b on testpc for T-056, gets the context the 22 KB cut assumes instead of ollama's default.
- The standard's pre-commit hook (llm_vibecoding_standard 2.16.0) calls `own fast --repo DIR` under `-P` with
  `PYTHONPATH` the checkout alone; that call, its exit codes and overrides are a contract kept for the fleet
  (D-155), checked in a plain repo, under `commit -a`, in a nested adopter and in a linked worktree (journal 0080),
  and pinned by a test. Nothing in the pass changed.
- `own mark --profile NAME --id ID --as real|not-a-bug|accepted-risk [--reason TEXT]` records a project's answer to a
  finding it was sent (D-154, T-070); `not-a-bug` and `accepted-risk` need a reason and accept the finding. `own
  status` counts the answers per project and real of answered across the projects; the `--json` contract is 5
  (`answers` per project).
- `LICENSE`: GPL-3.0-or-later (D-151); publishing still waits on D-021.
- A `claude` that exits nonzero on an API error (the monthly limit hit during T-034's runs, 2026-10-23) now has the
  result event's text in the ERROR's reasons; before, the reason read `claude exited 1:` and named nothing, so
  0.5.7's line below held only for a zero exit. Held out of a version bump while T-034's rows measure 0.5.7
  (`__version__` is in the review cache key).
- The fast pass's npm rule (D-141) reads npm's malware placeholder with a `.N` suffix (`0.0.1-security.2`) as removed,
  as it read the bare `0.0.1-security`. Before, a package staged at such a placeholder passed: 16 of the 21 names
  spike S17 started from (journal 0069).
- The fast pass blocks an npm or PyPI package a staged lockfile adds when its name looks like one of its registry's
  top names and is not one: one or two letters off, an affix around (`liblxml3`), or a longer name around
  (`definitely-not-requests`) (D-147, spike S18, journal 0071). `own fast --fetch-lists` fetches the lists by
  hand (hugovk's top 15,000 PyPI names, npm-high-impact); with none fetched a note prints and nothing blocks.
  C-21 165 of 168 (was 163); the lockfile replay still 0 of 56.

## 0.5.7 - 2026-10-23
- API-key billing beside the subscription (D-143, journal 0063, spike S16): `$XDG_CONFIG_HOME/fuguhiki/billing.toml`
  with `billing = "api"` and `key_file` (a non-empty 0600 file) sends every `claude` call to the key; no file is the
  subscription, as before; anything else stops the command. The key reaches `claude` only as `ANTHROPIC_API_KEY` in
  its environment; in the sandbox the key file is bound read-only at `/work/key` and a shell exports it, and the
  subscription's credentials file stays out. `audit`, `pr`, `own review`, `own sweep --review` and the model rows of
  `tools/trust.py` print the path once before their first call.
- An API error's own text ("API Error: 400 ...") is in the ERROR's reasons, cut to 300 characters.
- `make test` runs with a `XDG_CONFIG_HOME` that has no `billing.toml`, so no stub ever gets the owner's key.
- C-9 PASS 18 of 18 and C-8 PASS 14 of 14 rerun through this code on the key.

## 0.5.6 - 2026-10-22
- The fast pass vets a staged `package-lock.json` on npm (D-141, journal 0056, spike S15): an added package npm does
  not have (a 404, the `0.0.1-security` placeholder, no version left), one first released under 14 days ago, or an
  added or changed version npm no longer has, blocks. A git or other URL source prints "not vetted".
- C-21 measured again: names OSV lacks, npm 32 of 50 (was 0 of 50), PyPI 23 of 26; still FAIL, row 147 of 168.

## 0.5.5 - 2026-10-22
- The fast pass reads Datadog's malicious npm and PyPI names beside OSV's `MAL-` list (D-140, journal 0055), fetched
  by hand with `own fast --fetch-datadog` (names only, each file checked whole against GitHub's git blob id). A hit
  names its list and date; with none fetched, a note.
- `tools/trust.py --row C-21-datadog` (D-139, journal 0054) counts the pass without Datadog's list (independent:
  PyPI 23 of 26, npm 0 of 50 of the names OSV lacks) and reports the hook's run beside it (168 of 168, circular).

## 0.5.4 - 2026-10-22
- `fuguhiki pr`: a stranger's pull request through the upstream mode (T-035, D-136, D-137, journal 0053). The PR's
  head and its target branch are fetched over https or file only into a bare mirror under
  `~/.local/state/fuguhiki/pr/` (no checkout, no hook, objects checked); the PR's own commits are the units; stdout
  carries counts only and the report files are 0600 in a 0700 directory.
- The `pr` pack: categories MALICE, CI, BUILD, DEPS, AGENT, WEAKEN, INJECTION; blocking filename rules (workflows,
  build and install hooks, CLAUDE.md, `.claude/`, AGENTS.md, `.mcp.json`) that also cover unread sections.
- `packs.load` takes a pack's categories from its own schema; nai is unchanged.
- Trust: C-22 added (20, not measured). Live run on a synthetic PR: 3 of 3 plants FLAGGED, the clean commit CLEAN,
  about 15k tokens on claude-sonnet-5-5.

## 0.5.3 - 2026-10-22
- The floor runs eslint's `no-eval`, `no-implied-eval` and `no-new-func` over the tree's `.js`, `.mjs`, `.cjs` and
  `.jsx` (T-034 slice 2, D-132, D-133, journal 0052). No config or plugin of the tree loads, and eslint runs inside
  the sandbox (`sandbox.lint_argv`: no network, the tree read-only), so a dropped flag reaches nothing of the host
  (spike S14 run 2). A file eslint cannot parse is a LOW finding naming it unchecked; a file eslint skips fails the
  check.
- Trust: C-5 PASS 6 of 6 (was 2 of 6), C-7 14 of 14 with eslint.

## 0.5.2 - 2026-10-22
- `make trust` (T-034 slice 1, D-128, journal 0051): `tools/trust.py` measures README's Trust rows that need no model
  against planted fixtures. C-1, C-2, C-3, C-4, C-6, C-7, C-14, C-21 and C-18's floor part pass; C-5 fails until
  eslint is installed (H-11, T-034 slice 2, D-132). `--row C-21-replay` replays the lockfile commits of the repos the owner
  named.
- The floor (fixes the rows found): a tool that cannot start is a failed check, not a crash (C-7); osv-scanner's
  database download dates are recorded and printed (C-2); zizmor reads workflows, composite actions and Dependabot's
  config with `--persona auditor`, two always-firing audits dropped (C-3, D-129): the next sweep reports the newly
  reached classes; shellcheck's SC2086 is kept on lines whose command is rm, cp, mv, eval, chmod, chown, ln, dd or
  xargs (C-4, D-130).
- The fast pass (C-21, D-131): an added package's staged version must exist on its registry (no extra lookup), and
  what a staged `Cargo.lock`, `uv.lock` or `package-lock.json` adds is checked offline against OSV's `MAL-` entries in
  the floor's cached databases (an index in `cache/osv/mal-index/`, rebuilt when a database changes).

## 0.5.1 - 2026-10-22
- The commit fast pass (T-029, D-124..D-127, journals 0048 to 0050): `own fast [--repo DIR] [--slow]` over the staged
  index for llm_vibecoding_standard's pre-commit hook. It runs gitleaks on the staged diff, shellcheck on staged
  scripts, and looks up on crates.io and PyPI the packages a staged `Cargo.lock` or `uv.lock` adds or changes. It
  blocks a missing name, a first release under 14 days old, and a publisher who published no earlier version of the
  crate. Exit 0 pass, 1 blocked, 2 could not run. crates.io is asked at most once a second; immutable answers are
  cached in the store's `fast_cache.json`; more than 20 uncached lookups need `--slow` once.
  `own fast accept --package|--secret KEY --reason TEXT` records an override in `fast_accept.jsonl`.
- The floor's gitleaks no longer obeys the scanned project's `.gitleaks.toml`, `.gitleaksignore` or `gitleaks:allow`
  (S13, journal 0049): each one hid a planted key. No profiled project used them.

## 0.5.0 - 2026-10-22
- Fuzzing by hand (T-032, D-121..D-123, journal 0047): `own fuzz --profile N --seconds S [--target T] [--plan]`
  runs a project's own cargo-fuzz targets named in its profile's `fuzz_targets`; forks are refused. bench_kit's
  marker is asked before each target and a busy answer stops the rest. The tree comes from git objects; the crates
  are fetched `--locked` in the sandbox with the network only, then built and run without it, on Arch's stable
  `rust` with `RUSTC_BOOTSTRAP=1` (S12, journal 0046). A crash's input is kept 0600 under the store's
  `fuzz/<name>/<target>/` and recorded as an open `fuzz` finding quoting the source line the panic names; a row
  per target goes to `reviews/<name>/fuzz.jsonl`.

## 0.4.5 - 2026-10-22
- The verdict call writes `reach` before `verdict` (who the attacker is, where the input enters, what they gain, or
  `nothing`), the verdict follows from it, and the pack carries the rule to judge what the code does, never a name
  (journal 0045). The reach is kept in the note. S11 arm V2: 6 of 7 on the tuned findings (the same miss, a
  deployment-dependent weakness), 3 of 3 held out; its bar of 7 of 7 failed, and the pack is kept as the measured one.

## 0.4.4 - 2026-10-22
- The verdict call (T-055, D-120, O-9 ruled): the review calls never hold a local finding, and `--local-hints` is
  gone. After them, on the same sandbox copy with the same read-only tools, one call per 20 open local findings of
  the range answers each with its own pack (`verdict_prompt.md`, `verdict_schema.json`): confirmed, refuted or
  unsure, as a note tagged `call: verdict`. A finding is picked when it is in the range's files, or when a local run
  over the range's commits named it, so a wrong path still reaches it. Rows go to `reviews/<name>/verdicts.jsonl`,
  never coverage. A noted finding is not asked again; an unanswered one makes the call INCONCLUSIVE and is asked
  next time. `own review --plan` and `own sweep`'s budget count the verdict calls.
- S11 arm V: 6 of 7 answers right, 5 of 6 on arm H's findings, the wrong-path one answered (journal 0044).

## 0.4.3 - 2026-10-22
- The local model first (T-055, D-118, O-8 ruled): `own local` runs its pass alone, by hand; `own review
  --second-opinion` runs it before the Claude calls. A call's open findings reach the reviewer as numbered hints, the
  scanners' and the local model's (with model, category and claim) in two blocks; the reviewer answers each in an
  optional `hints` array (confirmed, refuted, unsure, one line why), stored as a note on the finding
  (`Store.annotate`, the newest 20), never a status change. A call now gets the hints of its own files only.
- A `review-local` finding blocks the gate like any open finding (unchanged, now ruled).
- The local model's findings among the hints only with `own review --local-hints` (D-119): S11 arm H, the reviewer
  with them as hints, lost one plant of the four it otherwise matched (journal 0043). The scanners' hints stay
  numbered and answered.

## 0.4.2 - 2026-10-22
- A rewrite's profile names its prototype (`prototype_repo`, `prototype_ref`, T-048, D-116): `own review` copies the
  prototype's tree at that ref without claims, binds it read-only at `/work/prototype` and names it to `claude` with
  `--add-dir`; the prompt asks for guards the rewrite lacks, schema category `GUARD`.
- `own review --second-opinion LOCAL_MODEL` (T-049, D-117): after the reviewer, the same range goes to a model on the
  local ollama (gemma4-vk), tool-less, its answer held to the schema; a file whose diff alone passes 22 KB is cut at
  hunks; thinking off (`think: false`) with a 6144-token answer cap, an answer cut at the cap INCONCLUSIVE; findings
  stored as `review-local`, rows in `local.jsonl`, never coverage; bench_kit's marker is asked before each call.

## 0.4.1 - 2026-10-22
- A floor sweep of an own project marks fixed each open finding whose check ran and no longer reports it, and
  reopens a fixed one reported again; failed checks, accepted and reviewer findings and forks are left alone (D-114).
- `own sweep` (T-030, D-115), run by hand, never on a timer: the floor over every profile with `sweep = true`, then
  the review plan with its tokens; `--review --model ID --budget N` runs the reviews that fit, a range left
  INCONCLUSIVE at the same head waits for `--retry NAME`, an ERROR call stops the rest. Profile keys `sweep`, `pin`,
  `review_from`.

## 0.4.0 - 2026-10-22
- `own review` leaves licence files and unchanged copies of llm_vibecoding_standard's tooling out of the diff and
  names them (D-111); a CLEAN call that lists an unread file of the copy as unexamined is INCONCLUSIVE, unless another
  call showed it or it was left out on purpose.
- `own review --whole [--pin REF]` (D-112): the whole tree at the pin against the empty tree, covering every commit
  reachable from it; a tree with nothing to show logs one OK row and makes no call.
- `own gate`, `own stamp`, `own stamp verify` (T-033, D-113): the gate (sweep at the pin with every check run, every
  commit reviewed OK, no finding open at any severity), an HMAC-SHA256 stamp keyed by `stamp.key` in the store, and
  its check for release-check. Status contract 4: `stamp`.

## 0.3.0 - 2026-10-22
- `fuguhiki own review --profile NAME --range BASE..HEAD --model ID [--plan]` (T-046, D-109): one `claude -p` call per
  60 KB of the range's diff, with Read, Grep and Glob in the bwrap sandbox (D-103) over a copy of the tree at the
  head written from git objects without the author's claims or agent files; no commit message, claim or lockfile in
  the diff; open floor findings as hints; the system prompt is S11 arm A's text (D-108).
- The answer is judged: any MEDIUM+ finding is FLAGGED; FLAGGED without one, a model INCONCLUSIVE, or a file not
  shown and not read is INCONCLUSIVE, a check that did not run.
- Findings into the store as check `review`; raw events and a log row per call under `reviews/<name>/`; a commit not
  covered OK puts `review` into `checks_not_run`, so the release stays blocked. Status contract 3 adds `last_review`.
- `invoke.run` takes the tools, a sandbox wrap and a raw-output path; the outcome lists tool calls.

## 0.2.0 - 2026-10-18
- `fuguhiki own floor --profile NAME --pin REF` (T-044, D-102): gitleaks over the history, osv-scanner on every
  lockfile (offline databases), zizmor, actionlint, shellcheck and `deno lint` over the tree at the pin, written
  out of git objects; findings into the private store, counts out. A manifest with no lockfile is a finding (D-071).
- The sweep record keeps each tool's version and status; the status contract (2) lists the checks that did not run,
  and they block the release (D-059).
- A finding seen again takes the newest severity and tool version; its status stays.
- Run size in tokens, not dollars (D-101).

## 0.1.1 - 2026-10-16
- The pack's `unexamined` covers only material given and not read; INCONCLUSIVE negatives 12 to 3 (T-037, D-082).

## 0.1.0 - 2026-10-13
- The upstream auditor: invocation builder, `git-range`, the `nai` pack, prefilter, runner with cache, merge and
  report, CLI (journal 0007, 0008, 0015).
