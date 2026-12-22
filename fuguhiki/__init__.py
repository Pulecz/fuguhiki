"""fuguhiki: a security second look at the owner's LLM-written code (the own-projects mode: scanners, fuzzing, a
reviewer), and an auditor of changes in projects the owner does not control (`claude -p` behind deterministic rules).

DESIGN.md is the source of truth; each module names the decisions it implements.
"""

# Bumped when a change would invalidate cached review results (it is part of the cache key, T-012, D-053).
__version__ = "0.5.14"

