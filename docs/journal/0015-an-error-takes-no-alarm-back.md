# 0015 - An error takes no alarm back

- **Date:** 2026-12-22
- **Commits:** 52d5644 and the commit after it
- **Tier:** 2
- **Decisions:** D-249

> Plain English. The last change made sure that an error while one package is judged does not end the run. It did so by
> throwing away what was known, and that could be the most important thing: that the model had called the package malicious.

## What + why
- **The alarm.** A stop by the safeguards and the verdict both survive an error now. A verdict whose evidence could not be
  checked blocks the release until somebody looks, and says why.
- **The length of a quote** is counted with one space between its words again. Counted without white space, code of a few
  characters a line lost quotes that had passed.
- **Looked for of the same kind:** the files of a package were first looked at outside the step that catches every error. They
  are looked at inside it now.

## Results
- The review of 71f6b6f..b48139f on claude-opus-5-6 reported 2 LOW findings, the first two points above.
- The 20 answers measured in journal 0012 are judged the same by the changed code. The suite has 662 tests here.

## Assumptions + risks
- **Assumed:** an error in the judging is rare, so a flag without checked evidence is too.

## Open questions
None.
