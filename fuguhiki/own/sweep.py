"""`own sweep` (T-030, D-115): run by hand, never on a timer. For every profile with `sweep = true`, the most exposed
first: the floor at the profile's pin (D-114 closes what it no longer reports), then the review plan: the commits not
covered OK, the range that covers them and the tokens it would take. The review part runs only when asked
(`--review`, on the owner's go), within a token budget; a run that does not fit waits for the next sweep, and since
coverage is kept per commit, a sweep skipped or cut short leaves no gap.

A repeat sweep of unchanged code finds only what changed outside it: new advisories against pinned dependencies and
new scanner rules. The review has nothing to look at then, and makes no call.
"""
import dataclasses
import subprocess

from fuguhiki import gitrange, invoke
from fuguhiki.own import review

EXPOSURE_ORDER = ("network", "strangers-input", "local")


class SweepError(RuntimeError):
    """A profile the sweep cannot plan (a pin or a `review_from` git cannot resolve)."""


def fleet(st):
    """The profiles with `sweep = true`, the most exposed first (D-115)."""
    return sorted((p for p in st.profiles() if p.sweep), key=lambda p: (EXPOSURE_ORDER.index(p.exposure), p.name))


def _resolve(repo, rev):
    try:
        return gitrange.resolve(repo, rev)
    except gitrange.GitError as exc:
        raise SweepError(f"{rev!r} in {repo}: {exc}") from None


def _rev_list(repo, *args):
    result = subprocess.run(["git", "-C", str(repo), "rev-list", *args], env=gitrange.git_env(), capture_output=True,
                            stdin=subprocess.DEVNULL, check=False)
    if result.returncode != 0:
        raise SweepError(f"git rev-list in {repo}: {result.stderr.decode(errors='replace').strip()[-200:]}")
    return result.stdout.decode().splitlines()


def pending(repo, coverage, head, review_from=""):
    """(base, uncovered) for the commits reachable from `head` (a full id) that are neither covered OK nor at or before
    `review_from`. `base` is the newest first-parent ancestor of `head` that has no such commit among itself and its
    ancestors, so `base..head` holds every one of them; None means the whole tree (D-112). `uncovered` lists them,
    parents first, and is empty when there is nothing to review."""
    parents, order = {}, []
    for line in _rev_list(repo, "--topo-order", "--parents", "--end-of-options", head):
        commit, *ps = line.split()
        parents[commit] = ps
        order.append(commit)
    excluded = set()
    if review_from:
        start = _resolve(repo, review_from)
        if start not in parents:
            raise SweepError(f"review_from {review_from} is not an ancestor of {head[:12]} in {repo}")
        excluded = set(_rev_list(repo, "--end-of-options", start))
    uncovered = {c for c in order if c not in excluded and coverage.get(c) != invoke.OK}
    if not uncovered:
        return head, []
    dirty = {}
    for commit in reversed(order):   # topo order lists children first, so reversed has every parent before its child
        dirty[commit] = commit in uncovered or any(dirty.get(p, False) for p in parents[commit])
    base, commit = None, head
    while commit is not None:
        if not dirty[commit]:
            base = commit
            break
        commit = parents[commit][0] if parents[commit] else None
    return base, [c for c in reversed(order) if c in uncovered]


def last_run_held(st, name, base, head):
    """True when the latest review run over this very range (the same head, and the same base or both whole) has an
    INCONCLUSIVE call: the reviewer already said it could not finish there, so the sweep does not pay for it again
    unless named (D-115). An ERROR run is retried: it is the call that failed, not the review."""
    rows = st.reviews(name)
    runs = [r["run"] for r in rows if r["head"] == head
            and (r.get("whole", False) if base is None else not r.get("whole", False) and r["base"] == base)]
    latest = {r.get("part", 0): r for r in rows if runs and r["run"] == runs[-1]}   # a follow-up replaces its part
    return any(r["status"] == invoke.INCONCLUSIVE for r in latest.values())


@dataclasses.dataclass
class Item:
    """One profile's review plan. `note` says why it does not run (floor only, covered); `held` that its range came
    back INCONCLUSIVE at the same head."""
    prof: object
    head: str = ""
    base: str | None = None
    uncovered: list = dataclasses.field(default_factory=list)
    calls: int = 0
    estimate: int = 0
    note: str = ""
    held: bool = False
    size: str = ""   # how the estimate was made: measured on the model's logged calls, or prompts only (T-086)


def plan(st, prof, model=None):
    """The review plan for one profile; nothing is run. The estimate is in the budget's unit: per call the larger of
    the prompt and the median `in` of `model`'s logged calls (T-086); with no `model` or none logged, the prompts
    alone, and the plan line says the reads are unknown."""
    head = _resolve(prof.repo, prof.pin)
    if prof.fork and not prof.review_from:
        return Item(prof, head, note="floor only: a fork without review_from (D-115)")
    base, uncovered = pending(prof.repo, st.review_coverage(prof.name), head, prof.review_from)
    if not uncovered:
        return Item(prof, head, base, note=f"every commit up to {head[:12]} covered OK")
    proto = review.prototype_of(prof)
    base_sha, head_sha = review.resolve_range(prof.repo, base, head)
    calls = review.plan_calls(prof.repo, base_sha, head_sha, prof, st.findings(prof.name),
                              prototype=proto and proto[2])[0]
    system_prompt = review.load_pack(prof)[0]
    prompts = [review.prompt_tokens(c, system_prompt) for c in calls]
    m = review.measured(st, model, kind="range") if model else None
    if m is None:
        estimate = sum(prompts)
        size = f"prompts only: {'no logged run of ' + model if model else 'no --model'}, reads unknown"
    else:
        estimate = sum(max(p, m.in_median) for p in prompts)
        size = (f"{m.basis()}, "
                f"~{m.seconds_median * len(calls) / 60:.0f} min wall")
    return Item(prof, head, base, uncovered, len(calls), estimate, held=last_run_held(st, prof.name, base, head),
                size=size)


def tokens_in(tokens):
    """The input side of a token dict (fresh, cache read and cache write), the unit of the budget (D-101, D-115)."""
    return 0 if not tokens else tokens["input"] + tokens["cache_read"] + tokens["cache_write"]


def review_part(st, items, model, budget, retry=(), timeout=900, **run_args):
    """Run the planned reviews in order while they fit the budget. Returns (tokens spent, [(item, outcome, rows)]),
    outcome one of: ran, held, deferred, never fits, stopped. An ERROR call stops the rest (D-115): the next ones would
    most likely fail the same way (quota, network)."""
    spent, results, stopped = 0, [], False
    for item in items:
        if item.note or not item.uncovered:
            continue
        if item.held and item.prof.name not in retry:
            outcome = "held"
        elif stopped:
            outcome = "stopped"
        elif item.estimate > budget:
            outcome = "never fits"
        elif spent + item.estimate > budget:
            outcome = "deferred"
        else:
            rows = review.run(st, item.prof, item.base, item.head, model, timeout=timeout, **run_args)
            spent += sum(tokens_in(r.get("tokens")) for r in rows)
            stopped = any(r["status"] == invoke.ERROR for r in rows)
            results.append((item, "ran", rows))
            continue
        results.append((item, outcome, []))
    return spent, results


NOT_OK = ("held", "never fits", "stopped")


def failed(results):
    """True when the review part left something a person must look at: a call not OK, a range held, one that never fits
    the budget, or the rest stopped by an ERROR. A deferred range is not: the next sweep takes it."""
    return any(outcome in NOT_OK or any(r["status"] != invoke.OK for r in rows) for _, outcome, rows in results)


def summary_line(item):
    """One plan line, counts only (D-065)."""
    if item.note:
        return f"{item.prof.name}: {item.note}"
    span = f"whole tree at {item.head[:12]}" if item.base is None else f"{item.base[:12]}..{item.head[:12]}"
    held = f"; held: its last run here was INCONCLUSIVE (--retry {item.prof.name} to run it again)" if item.held else ""
    return (f"{item.prof.name}: {span}, {len(item.uncovered)} commit(s) not covered OK, {item.calls} call(s), "
            f"~{item.estimate:,} tokens in ({item.size}){held}")

