# 0010 - A build may run any file

- **Date:** 2026-12-22
- **Commits:** this commit
- **Tier:** 2
- **Decisions:** D-243

> Plain English. Some packages are built on the machine that installs them, and a build can run any file it was sent. Every
> source file of such a package must now be opened, and what the build names must be read to the end.

## What + why
- The review of 8cb53b9..252fe63 found five faults, all about builds from source. The rule now starts from every file of the
  archive and leaves out C sources and documents that no build file names. Before, it listed the ways in which a build
  names a file.

## Assumptions + risks
- **Assumed:** a C source, and a document that no build file names, run nothing by themselves. **Would break if:** a build
  put the name of a README together and ran its text; the build file that does so is read whole.

## Open questions
None.
