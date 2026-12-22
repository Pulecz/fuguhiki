# 0009 - What runs first, by experiment

- **Date:** 2026-12-22
- **Commits:** this commit
- **Tier:** 2
- **Decisions:** D-242

> Plain English. The program checks that the model read the files of a new package that run first. That list was written from
> memory and had gaps. It is now made by installing one harmless package for each way and looking at what runs.

## What + why
- The review of 22c79c0..8cb53b9 found two ways to an OK that nobody earned, and a probe found a third.
- 19 of 39 ways ran code that was not on the list. They are owed, refused or counted now.

## Results
- Of 112 well-known packages none becomes unreadable; 79 owe the same files as before, 28 owe 1 to 4 more.

## Assumptions + risks
- **Assumed:** the ways tried are the ways there are. **Would break if:** an installer or Python adds one.

## Open questions
None.
