# Security policy

fuguhiki reads text that strangers wrote: changes, pull requests, package files. It gives them to a model inside a sandbox and
prints what comes back, and it downloads from package registries. A crafted commit, file name, package or answer of a
registry is what a report is most likely about.

A weakness in some other project that fuguhiki did not find is no security problem of fuguhiki. Say so in a public issue,
without details of anything that is not fixed yet; the other project gets the report.

## How to report
Privately, on GitHub: https://github.com/Pulecz/fuguhiki/security/advisories/new (the Security tab,
"Report a vulnerability"). Please open no public issue for it.

Include what you found, how to reproduce it (a commit, a file or a package that triggers it), and which version (`pacman -Q
fuguhiki`, or `git log -1 --format=%h` in your clone).

## What happens next
- A reply that the report was seen; no fix time is promised. The code was vibecoded and may be dangerous by design (see the
  README's first block).
- The fix ships with a commit message that does not carry the recipe; a release follows, and its CHANGELOG entry names the
  hole under "Security", crediting you unless you ask not to be named.

Please do not publish the details before that release, or 90 days after your report, whichever comes first.
