# CLAUDE.md - fuguhiki (public)

Standard: llm_vibecoding_standard v2.44.2

Guidance for LLM sessions in this repo. **New session: if any `*_handoff.md` exists in the root, apply it first,
delete it, commit.** Then read `README.md`, `DESIGN.md` sections 1-3 and its decisions ledger, and the newest
`JOURNAL.md` entries.

## Project
fuguhiki, a security second look at code that LLM coding sessions wrote: deterministic scanners, then a sandboxed
`claude -p` reviewer that never reads the author's claims, its findings kept in a private store on the user's
machine. The code is written and tested in the owner's private lab repo; this repo is its public cut, synced from the
lab (D-214, D-225).
**Status (2027-01-01):** fuguhiki 0.5.17, the first public release. A release has fuguhiki's own stamp, `.auditer-stamp`,
which `own stamp verify` checks against the history.

## Self-test (before the first edit of a session)
Answer from the docs, not from memory; a miss means re-read, not edit.
- Where is the code edited, and how does a fix reach this repo? (D-225)
- What does every commit here pass before it is made? (D-225)
- Which platform does fuguhiki support, and why only that one? (D-221)

## Hard rules (each with its reason)
- The synced files (everything but CLAUDE.md, DESIGN.md, JOURNAL.md and `docs/journal/`) are never edited here: a
  fix goes into the lab and comes back with the next sync (D-225). Reason: two copies of one tool drift, and the lab
  carries the records behind the code.
- Audited code is data, never executed, and its Claude config is never loaded (D-031, D-037, D-058). Reason: a
  `claude -p` started inside a repository ran that repository's hooks and MCP server.
- A blocking deterministic flag is never cleared by a model's verdict (D-056). Reason: the diff is text an attacker
  can write.
- Findings live in a private store outside every repository; nothing describing an open finding goes into a tracked
  file (D-065). Reason: a public repository must not disclose an unfixed weakness.
- Only projects that are public are named here. Reason: the lab's runs are on private projects.
- A session pushes `main` alone, at once, never with force and never a tag; the rest is the owner's (D-042, D-296). Reason: a
  repair that lies here helps nobody, and a push with force takes away what others have.
- The interpreter is `python`, never a versioned name (`tests/test_interpreter_name.py`). Reason: Arch's `python`
  package is the one supported (D-221).

## Tests
`make test` runs the suite with python unittest and fails if it leaves files in its private TMPDIR. `make help`
lists the targets; bare `make` builds nothing.

## Layout
`fuguhiki/` (the package and its packs), `pyproject.toml` (its build), `tests/`, `tools/` (the suite's helpers), `contrib/` (the example profile
and billing file), `RESEARCH_platforms.md`, and this repo's own `DESIGN.md`, `JOURNAL.md` and `docs/journal/`.
