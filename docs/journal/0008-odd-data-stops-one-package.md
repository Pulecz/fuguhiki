# 0008 - Odd data stops one package, and a wheel has one reading

- **Date:** 2026-12-22
- **Commits:** this commit
- **Decisions:** D-240, D-241

> Plain English. A broken package name could end a whole check with an error, so the packages behind it were never read. Now
> it costs only itself. A wheel, which is a zip file, got the strict rule that tar archives already had. And a package can no
> longer make the text long that the model is paid to read.

## What + why
- The synced files at the lab's fixes (D-225). `CHANGELOG.md` lists what a user notices.

## Assumptions + risks
- **Assumed:** tools that build wheels write no spare bytes between the members. **Would break if:** one did; its wheels are
  then not read, and the terminal says so.
