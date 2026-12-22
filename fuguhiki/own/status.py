"""The status contract other tools read (D-066, D-080; as bench_kit:D-061): `python -m fuguhiki own status --json`.

Per project: its exposure, its open findings by severity, the accepted and fixed counts, the project's answers to the
findings it was sent (D-154), the last sweep and the last
review, the checks that did not run (the reviewer's `review` among them, D-109), the newest stamp's commit and date
(D-113), and whether the release gate blocks (D-059: an open HIGH or CRITICAL finding, or a check that did not run; the
stamp's own gate is stricter, D-113: it alone compares the sweep and the reviews with a commit). Counts and tool names only:
no file, line or finding text leaves the store through this contract. `contract` is bumped on any change of shape.
"""
from fuguhiki import __version__
from fuguhiki.own import stamp as stamp_mod
from fuguhiki.own import store as store_mod

# 2: checks_not_run added, and it joins release_blocked (T-044); 3: last_review, `review` (T-046); 4: `stamp` is
# {commit, date} or null (T-033); 5: `answers`, the projects' answers to the findings they were sent (D-154)
CONTRACT = 5


def status(store):
    projects = []
    for p in store.profiles():
        rows = store.findings(p.name)
        open_by = {s: 0 for s in store_mod.SEVERITIES}
        for r in rows:
            if r["status"] == "open":
                open_by[r["severity"]] += 1
        projects.append({
            "name": p.name, "exposure": p.exposure, "fork": p.fork,
            "open": open_by,
            "accepted": sum(1 for r in rows if r["status"] == "accepted"),
            "fixed": sum(1 for r in rows if r["status"] == "fixed"),
            "answers": {v: sum(1 for r in rows if r.get("verdict") == v) for v in store_mod.VERDICTS},
            "last_sweep": store.last_sweep(p.name),
            "last_review": store.last_review(p.name),
            "checks_not_run": store.checks_not_run(p.name),
            "stamp": stamp_mod.latest(store, p.name),
            "release_blocked": open_by["HIGH"] + open_by["CRITICAL"] > 0 or bool(store.checks_not_run(p.name)),
        })
    return {"contract": CONTRACT, "fuguhiki": __version__, "projects": projects}
