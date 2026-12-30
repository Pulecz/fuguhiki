"""Repaired findings that a later read did not report again are closed (T-217, D-274).

A project writes down which commit repairs a finding (`own mark --fixed-in`), and the finding stays open: whoever wrote the
code does not clear it alone. What closes it is a run of `own review` that was made anyway. The run was on the release model
and all of its calls are OK, it asked the question that had found the finding, the repair is in the tree or the change that it
read, it was shown the file, and it did not report the finding again. The call over the entry points shows no change: it answers
for the files that it read to their last line, as they were at the run's head (D-289). Who started the run does not matter. A
HIGH one is only named, since its repair is read by hand too; so is one that any run reported after its repair. No model is
called here.
"""
import dataclasses
import functools

from fuguhiki.own import review, stamp, store

BY_HAND = ("HIGH", "CRITICAL")   # a reviewer that says nothing is weaker evidence than one asked about the repair


@dataclasses.dataclass
class Settled:
    """The open findings with a known repair, by what the runs say of each: {id: run}, and the ids no run answers."""
    closed: dict = dataclasses.field(default_factory=dict)
    by_hand: dict = dataclasses.field(default_factory=dict)   # answered as those in `closed`, but HIGH
    again: dict = dataclasses.field(default_factory=dict)     # reported after the repair
    left: list = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class _Run:
    name: str
    first: dict   # its first log row
    good: bool    # on the release model, and every call of it OK, or one at least where they count one by one (D-287)
    ids: set      # the findings it reported
    fine: set | None = None   # the files of the calls that are OK, where not all are
    entry: list = dataclasses.field(default_factory=list)   # the rows of its calls over the entry points


def _runs(st, name):
    """The runs of a project's log, the oldest first."""
    groups = {}
    for row in st.reviews(name):
        groups.setdefault(row["run"], []).append(row)
    out = []
    for run, rows in groups.items():
        whole, calls = store.run_status(rows) == "OK", review.call_files(rows)
        fine = None if whole or calls is None else {name for status, names in calls.values() if status == "OK" for name in names}
        out.append(_Run(run, rows[0], rows[0].get("model") == stamp.RELEASE_MODEL and (whole or bool(fine)),
                        {fid for row in rows for fid in row.get("finding_ids") or ()}, fine,
                        [row for row in rows if row.get("entry_points")]))
    return out


def _shown(repo, run, files):
    """Those of `files` that the run was shown: whole, or for a range what it says has changed."""
    tree = review.tree_files(repo, run.first["head"]) or {}
    names, paths = [name for name in files if name in tree and (run.fine is None or name in run.fine)], run.first.get("paths")
    if paths:
        names = [name for name in names if review.under(name, paths)]
    elif not run.first.get("whole"):
        base = run.first.get("base")
        changed = set(review.changed_files(repo, base, run.first["head"])) if base and review.tree_files(repo, base) is not None else ()
        names = [name for name in names if name in changed]
    return set(review.whole_files(repo, run.first["head"], names)) if names else set()


def settle(st, prof, write=True):
    """Close what the runs in the log have answered; with `write` False only say what would be closed. A `Settled`."""
    rows = [row for row in st.findings(prof.name) if row["status"] == "open" and row.get("fixed_in")]
    out, runs = Settled(), _runs(st, prof.name) if rows else []
    # The call over the entry points asks the ordinary question, and its log is one of its own: it can have found a finding, and
    # it can report one again. It closes none, so it is no run of `runs`.
    alone = [_Run(row["run"], row, False, set(row.get("finding_ids") or ()))
             for row in (st.reviews(prof.name, log=review.ENTRY_LOG) if rows else ())]
    entry = {fid for run in alone for fid in run.ids}
    files = sorted({row["file"] for row in rows})

    @functools.cache
    def holds(commit, sha):
        return stamp._git(prof.repo, "merge-base", "--is-ancestor", commit, sha).returncode == 0

    @functools.cache
    def shown(number):
        return _shown(prof.repo, runs[number], files)

    @functools.cache
    def read_whole(number):
        return {name for row in runs[number].entry for name in review.entry_files_read(st, prof.name, prof.repo, row, files)}

    def repair_read(commit, first, name):
        """Is the repair in the tree that a run read, and in the change of the file `name` when it was shown no more than that?"""
        if not holds(commit, first["head"]):
            return False
        if first.get("paths") or first.get("whole"):
            since = (review.bases_of(first) or {}).get(name)   # of an `--unread` run
            return since is None or not holds(commit, since)
        return bool(first.get("base")) and not holds(commit, first["base"])

    for row in rows:
        fid, ids, commit = row["id"], {row["id"], *row.get("merged", ())}, row["fixed_in"]
        packs = {review.pack_of(run.first) for run in runs if run.ids & ids} | ({None} if ids & entry else set())
        again = [run for run in alone + runs if run.ids & ids and holds(commit, run.first["head"])]
        read = [run for number, run in enumerate(runs) if run.good and review.pack_of(run.first) in packs
                and (repair_read(commit, run.first, row["file"]) and row["file"] in shown(number)
                     or holds(commit, run.first["head"]) and row["file"] in read_whole(number))]
        if again:
            out.again[fid] = again[-1].name
        elif not read:
            out.left.append(fid)
        elif row["severity"] in BY_HAND:
            out.by_hand[fid] = read[-1].name
        else:
            out.closed[fid] = read[-1].name
    if write and out.closed:
        commits = {row["id"]: row["fixed_in"] for row in rows}
        done = st.close_repaired(prof.name, {fid: (commits[fid], f"repaired in {commits[fid][:12]}, not reported again by run {run} "
                                                   "(D-274)") for fid, run in out.closed.items()})
        out.closed = {fid: out.closed[fid] for fid in done}
    return out
