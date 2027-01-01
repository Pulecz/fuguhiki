# 0028 - No lockfile is passed over, fuguhiki 0.5.18

- **Date:** 2027-01-01
- **Commits:** this commit
- **Tier:** 2
- **Decisions:** D-300

> Plain English. A lockfile is the list of the packages that a project installs. fuguhiki checks what a change adds to such a
> list. Three places asked "do I know this file?" and took "no" for "nothing in it". Now a list that is not read is named.

## What + why
fuguhiki read its own version 0.5.17 and found this.

- **The same file under another name.** npm before version 12 takes `npm-shrinkwrap.json` instead of `package-lock.json`
  when both are there. No check read it. Now each one reads it like the other.
- **The same table under another key.** uv reads `[[distribution]]` as `[[package]]`, and cargo reads the `[root]` of an old
  file as one more package. Such a file counted as empty. Now every table at the top of the file that names a package is one.
- **A kind that is not read.** `own review --packages` ended with 0, "every file was read and nothing was found", over a change
  whose new packages stand in a `yarn.lock` or a `poetry.lock`. Now it names the kind and ends with 3. The commit hook and the
  scanners name such a file too, also when only its name says what it is.
- **A lockfile that is a link** is named as not read, whether the change touched it or not.

The advisories of `bun.lock`, `pdm.lock`, `pylock.toml` and `gems.locked` are looked up too.

Ruled out: to stop a commit with a lockfile of an unknown kind. That would stop every project in a language that is not checked
here.

## Results
- `make test` and `make docs-check` pass. Each new test was seen failing first.

## Assumptions + risks
- **Assumed:** a lockfile's name says that it is one. **Would break if:** a tool pins packages in a file with a name like
  `packages.txt`; then no note comes.

## Open questions
None.
