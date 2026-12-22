# 0011 - An install script is followed only when it is plain

- **Date:** 2026-12-22
- **Commits:** this commit
- **Tier:** 2
- **Decisions:** D-244

> Plain English. Some npm packages run a script when they are installed. The program follows such a script only when it has
> one simple, known shape. In every other case it demands that each file of the package is opened.

## What + why
- The review of 252fe63..1587173 found six faults. Four were places where the rule of 0010 had been made narrower so that
  honest packages owe less. The rule now lists what is allowed, where it had listed what is not.

## Assumptions + risks
- **Assumed:** the model opens a few hundred files when it is told to. **Would break if:** it stops earlier; then the
  package is not OK, and the output says how many were left.

## Open questions
None.
