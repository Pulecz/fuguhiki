# 0001 - The release candidate, fuguhiki 0.5.14

- **Date:** 2026-12-22
- **Commits:** this commit
- **Decisions:** D-227, D-228

> Plain English. The version that is meant to be released. It can be installed as an Arch package, it runs on a machine
> that has none of the author's other projects, and a newer model does the review before a release.

## What + why
- The synced files at the lab's 0.5.14 (D-225). `CHANGELOG.md` lists what changed since the first cut.
- `README.md` says who wrote the code and which models were measured, with their results.
- `pyproject.toml` builds the package; the PKGBUILD that uses it is not kept here (D-227).
- The standard's files are at 2.35.0.

## Assumptions + risks
- **Assumed:** the package's dependencies are those the code starts by path. **Would break if:** a build in a clean
  chroot misses one; that build has not been made yet.
- **Risk:** the review model was chosen on one run (D-228).
