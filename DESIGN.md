# fuguhiki (public) - Design

Design record of the public cut. fuguhiki's full record, with the runs behind each decision, is kept in the owner's
private lab repository (D-214); every D-nnn id in the code and in these files is an id of that record. This file
restates, under the same ids, the decisions a reader of this repository needs. `README.md` never claims more than
this file backs.

Status legend: DECIDED (D-nnn, date), UNDECIDED (open question named), REJECTED (reason).

## 1. Why this exists, honestly
LLM coding sessions write code and call it "tested and working". They rarely run the scanners that would contradict
them, and a review by the same session reads its own claims. fuguhiki runs those scanners, then a second model as a
reviewer that is never shown the author's account of the work, and keeps the findings out of every repository. It
also reviews changes in projects the user does not control, behind a deterministic prefilter. It has not earned
trust yet: LLM sessions wrote it, and its reviewers were measured on a few labelled sets by the same model family.

## 2. Place in the ecosystem, non-goals
For one person who audits their own projects and the upstream changes they depend on, on their own machine. It is
not a hosted service, a CI product or a replacement for a human security review; an empty report never means
"safe". The tools it was compared with are listed in `README.md` ("Why not ...").

## 3. Owner constraints
One owner, one workstation (Arch Linux), Claude Code on a subscription as the reviewer (D-030). The code was run on
the owner's projects only; no other setup has been tried (D-221).

## 4. Decisions ledger (restated from the lab's record)
| id | date | decision |
|----|------|----------|
| D-030 | 2026-10-11 | Every `claude` call is billed to the subscription; an API key is an option only where a billing file turns it on. |
| D-031 | 2026-10-11 | `claude -p` runs with an empty working directory outside the audited tree, under `env -i`, with `--safe-mode --setting-sources "" --strict-mcp-config --disable-slash-commands`; the billed model must equal the requested one. |
| D-037 | 2026-10-12 | Models are full ids, never aliases; any informational notice or safety stop makes the unit INCONCLUSIVE; a timeout kills only the call's own process group. |
| D-042 | 2026-10-12 | Pushes are the owner's only; a session never fetches, pushes or reads the remote. |
| D-056 | 2026-10-13 | Deterministic rules come in two tiers: a BLOCKING rule forces FLAGGED and no model verdict clears it; an ADVISORY rule is a hint shown to the model and in the report. |
| D-058 | 2026-10-16 | The owner's own code may be built and run, only in a sandbox (a throwaway copy, a fresh HOME, no network); upstream and fork code never runs. |
| D-065 | 2026-10-16 | Findings live in a private store outside every repository, mode 600; a released repository carries only a stamp (version, date, counts, all triaged) that a release check verifies. |
| D-078 | 2026-10-16 | CI workflows are checked by zizmor and actionlint. |
| D-121 | 2026-10-22 | A Rust fuzz target builds with Arch's stable `rust` and `cargo-fuzz`, only inside the sandbox; no nightly toolchain is downloaded. |
| D-133 | 2026-10-22 | eslint runs inside the sandbox: no network, the tree read-only, no credentials, `--no-config-lookup --no-inline-config`. |
| D-210 | 2026-11-29 | deno lint runs inside the same sandbox with `--no-config`. |
| D-214 | 2026-12-16 | fuguhiki goes public as a fresh repository seeded from the lab, every commit made through a gate; the lab is never pushed public. Against: two trees to keep in step. |
| D-219 | 2026-12-17 | The seed: the package, its tests, the suite's tools, `contrib/`, the Makefile and the standard's files; the lab's records, spikes, measurement sets and private review page stay out. |
| D-220 | 2026-12-17 | The seed's release-check hits: placeholder homes and addresses moved to the forms the check allows; 4 hits that are not private data (the sandbox's own home directories, 3, and a test's planted read of one, 1) ruled in `.release-check`, each with its reason and an exact count. |
| D-221 | 2026-12-17 | Arch Linux only; other distributions unsupported for now, macOS, FreeBSD and native Windows unsupported (no bubblewrap), WSL 2 running Arch untested. |
| D-225 | 2026-12-19 | This repository is written by the lab's `tools/public-sync.py` from the lab's HEAD, which deletes nothing; its own files are CLAUDE.md, DESIGN.md, JOURNAL.md, `docs/journal/` and `.auditer-stamp` (journal 0173). A commit is made only through a gate that runs release-check on the candidate and refuses a private-data, wording or identity failure, or an unruled project name. |
| D-227 | 2026-12-22 | fuguhiki is an AUR package from its first release. The PKGBUILD stays in the lab, as a tag cannot hold its own sum. Every scanner is a hard dependency, since a check that did not run blocks the gate. Without bench_kit, `own fuzz` says that nobody was asked whether a benchmark holds the machine; without llm_vibecoding_standard, a project's copy of its tooling is reviewed like other code. A `pyproject.toml` that declares no dependency needs no lockfile. |
| D-228 | 2026-12-22 | The release gate counts reviews by claude-opus-5-6 only. On the same labelled set it found 42 groups of further real weaknesses in one run, claude-fable-5-1 26 in three runs, claude-fable-5-2 11 in three. Against: it is one run of the three the rule asked, and the owner ruled after its result was seen; the findings were read by a session on the same model; it uses the most tokens. |
| D-229 | 2026-12-22 | The upstream and pull-request path reads a commit as git wrote it: merges against git's own merge, patches by their hunks. A part with no answer is inconclusive, never clean. Every changed `.pth` file is flagged. `pr` stops above `--max-calls` (200), and git's messages about a stranger's repository go to a private file. Against: an honest pull request of more than 200 calls needs the flag. |
| D-230 | 2026-12-22 | The floor takes no scanner configuration and no inline ignore from the tree it scans, and records each file it could not read, which the gate then asks for. All output spells out control characters. Against: a project's own reasoned ignore no longer silences its line; it is triaged in the store once. |
| D-231 | 2026-12-22 | The reviewer is told what it was not shown; only prose and result files are left out as claims. A fixed finding that is reported again is open again. Not taken: reopening an accepted finding because a later run grades it higher, since a model's grades differ from run to run. |
| D-232 | 2026-12-22 | The commit pass reads the index, and blocks a package whose file comes from anywhere but its registry. Accepting a package does not accept an entry that calls it malicious. |
| D-233 | 2026-12-22 | The added-package reader opens the wheel and the source archive, fetches from the registries only, and counts an answer only when everything that runs first was read. |
| D-234 | 2026-12-22 | Nothing that fuzzed code left behind is followed through a link, and crates are fetched without the tree's cargo configuration. A reviewer's call that read outside its copy is thrown away. Accepted: the reviewer's sandbox shares the network and holds the credential its own command line needs, as `claude -p` cannot run without them; the model itself has only Read, Grep and Glob. |
| D-235 | 2026-12-22 | The fixes of D-229 to D-234 were reviewed too, and the gaps found are closed. A package's file from any web address but its own on the registry blocks, as does a package that leaves its registry for a git source, and a lockfile that is a symlink. The added-package reader takes the wheel that installs on this machine, lays archives out as npm and pip do, and counts a package as read only when the log of the call shows it. A script full of control bytes is shown, not called a binary. Against: a large bundle that loads on import passes when some of it was read; a wheel for another Python than this machine's is counted and not read. |
| D-236 | 2026-12-22 | An archive or a lockfile entry that two programs may read in two ways is refused, not guessed at. The added-package reader does not read a tar with data after its end, a `package.json` that does not parse, or a version with two files that fit this machine equally well; an npm member with an unusual name and a link that leads nowhere count as left out. The commit pass takes a PyPI file's name from an address with nothing after it. Of 40 well-known packages none is refused by these rules. Against: an honest package with such an archive needs a look by hand. |
| D-237 | 2026-12-22 | Each header of a tar must be plain, or the archive is not read: one place for a name and one for a size, a right checksum, nothing behind the end of a text, no link name on a file, no bytes on anything but a file. Compared with the tar code of npm itself on 20,000 damaged archives: each one that fuguhiki reads whole holds the same files for npm. The reader also chooses only among the PyPI files that the lockfile lists, and stages what the install hooks of a bundled npm package run. Against: an honest package with an odd header needs a look by hand; none of 40 well-known packages has one. |
| D-238 | 2026-12-22 | The raw headers of a tar are walked from the first byte on, and what Python's tarfile shows must match them in name, size and place, or the archive is not read (amends D-237, which checked what Python had already parsed). The lockfile never chooses the PyPI file that is read: the best file of the registry for this machine is read, and when `uv.lock` does not list it, or lists the version twice, the package is not read. An npm package without a `package.json` is not read. Against: a lockfile older than a new wheel of the same version is refused too; none of 40 entries tried was. |
| D-239 | 2026-12-22 | What is compared is compared whole (amends D-238). Each file that `uv.lock` lists must be a file of the registry with that very URL and hash together, else the package is not read; a file without a URL or a hash counts as one that is not; names and versions are compared in PyPI's one spelling. A link in a tar must lead where its raw headers say, and no fact may come from two headers. Against: nothing seen; 40 of 40 entries of real lockfiles pass. |
| D-240 | 2026-12-22 | Odd data stops one package, never the run, and a wheel has one reading (amends D-236, D-238). A name, a registry's answer or an archive that the code cannot handle makes that package NOT READ, whatever the error; only a registry that cannot be reached ends the run. In `own fast` it stops the commit and names the package. A model's answer without the shape it was asked for is an error. A wheel is read only when its members follow each other from the first byte to the directory, with the same facts in both places. What a wheel keeps under `.data/purelib` counts as code that runs on import. Against: an honest wheel written in an unusual way is not read; of 86 well-known packages none is refused for it. |
| D-241 | 2026-12-22 | A package decides neither how long a request is nor how long the prompt is (completes D-240). A URL over 2,000 characters is never sent, and its package is not read. Each thing the registry says of a package is cut at 1,000 characters in the prompt, the list of files at 40,000 beside its 400 lines. Against: a mismatch that stands only behind the cut is not seen. |
