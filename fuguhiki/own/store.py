"""The private findings store (DESIGN 11, D-065, D-080): one directory outside every repo, directories 0700 and files
0600, holding the profiles and per project its findings and its last sweep. Nothing that describes a finding ever
goes into a tracked file; the store refuses a root that lies inside a git repository.

A finding is one record: the check family, the tool and its version (D-079), the severity, the file and the quoted
lines, and the status: open, fixed, or accepted with a written reason (D-059). Its id is a hash of what it rests on,
so a finding seen again on the next sweep is the same finding. A reviewer's finding also keeps its `detail` (the
category, the attacker, the explanation), outside the id.

The reviewer (D-109) also keeps, per project under `reviews/<name>/`, each call's raw event array and `log.jsonl`, one
row per call. A commit's coverage is the worst status of the latest run that covered it; a commit not OK makes
`review` a check that did not run, which the gate counts (D-059, D-063).
"""
import contextlib
import datetime
import fcntl
import functools
import hashlib
import json
import os
import pathlib
import tempfile

from fuguhiki.own import profile as profile_mod

SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
STATUSES = ("open", "fixed", "accepted")
VERDICTS = ("real", "not-a-bug", "accepted-risk")   # a project's answer to a finding it was sent (D-154)
SHORT = 8   # hex digits of an id in a letter; fewer name nothing
MAX_NOTES = 20   # notes kept per finding, the newest (D-118)
NOT_RUN = ("failed", "refused")
REVIEW_STATUSES = ("OK", "INCONCLUSIVE", "ERROR")   # best to worst


def run_status(rows):
    """The worst status among the calls of one run, each read from its latest row, as `Store.review_coverage` does; a run
    without all of its calls is INCONCLUSIVE at best."""
    calls = {row.get("part", 0): row["status"] for row in rows}
    found = [*calls.values(), *(["INCONCLUSIVE"] if len(calls) < rows[0].get("parts", 0) else [])]
    return max(found, key=REVIEW_STATUSES.index)
_FIELDS = ("check", "tool", "tool_version", "severity", "file", "lines")


class StoreError(RuntimeError):
    """The store cannot be used as asked (a root inside a repo, a bad finding, an unknown id)."""


class BusyError(StoreError):
    """Another run makes model calls on this computer now, and two of them never do at once (D-293)."""


_making = set()   # the lock files that this process holds: a sweep holds one while its reviews ask for it again


@contextlib.contextmanager
def calls_alone(root, what):
    """Everything that makes model calls, for whatever project, holds this one lock while it does (T-243, D-293). It is asked for
    before anything is copied or called, and never waited for: a session that waits for hours looks like one that hangs. The
    system gives it back when the process ends, however it ends. The file stays and names its last holder, for the refusal."""
    path = pathlib.Path(root).resolve() / "claude.lock"
    if path in _making:
        yield
        return
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), "r+", encoding="utf-8") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise BusyError(f"no call made: {handle.read(500).strip() or 'another run'} is making calls now, and model calls run one "
                            "after another (D-293). Start this again when that has ended") from None
        handle.truncate(0)
        handle.write(f"{what} (process {os.getpid()}, since {datetime.datetime.now():%Y-%m-%d %H:%M})\n")
        handle.flush()
        _making.add(path)
        try:
            yield
        finally:
            _making.discard(path)


def one_run(run):
    """`run(st, prof, ...)` makes model calls: it holds `calls_alone` while it does."""
    @functools.wraps(run)
    def alone(st, prof, *args, **kwargs):
        with calls_alone(st.root, f"a read of {prof.name}"):
            return run(st, prof, *args, **kwargs)
    return alone


def default_root(env=None):
    """`${XDG_STATE_HOME:-$HOME/.local/state}/fuguhiki/own` (D-069, D-080)."""
    env = os.environ if env is None else env
    base = env.get("XDG_STATE_HOME") or (env.get("HOME") and os.path.join(env["HOME"], ".local", "state"))
    if not base:
        raise StoreError("cannot place the store without XDG_STATE_HOME or HOME")
    return pathlib.Path(base, "fuguhiki", "own")


def inside_repo(path):
    """True when `path` or any parent holds a `.git`: a store there could end up tracked."""
    path = pathlib.Path(path).resolve()
    return any((p / ".git").exists() for p in (path, *path.parents))


def finding_id(finding):
    blob = "\x00".join([finding["check"], finding["tool"], finding["file"], *finding["lines"]])
    # surrogateescape: a file name that is not UTF-8 is a name too, and the id of any other finding stays as it was
    return hashlib.sha256(blob.encode("utf-8", "surrogateescape")).hexdigest()[:16]


def advisory_key(row):
    """(`name@version`, its advisory ids) of an osv-scanner finding, or None for any other (D-223). The ids are the
    finding's `advisories`, else the ones its quoted line `name@version: ID, ID` names (rows stored before D-223)."""
    if row.get("tool") != "osv-scanner" or not row.get("lines"):
        return None
    package, sep, named = row["lines"][0].partition(": ")
    ids = set(row.get("advisories") or (i.strip() for i in named.split(",") if i.strip()))
    return (package, ids) if sep and ids else None


def same_advisory(row, finding):
    """D-223: one advisory under another alias list. The database adds aliases (a CVE id assigned later), which moves
    the quoted line and so the id; the same check, tool, file and package with an advisory id in common is the same
    finding."""
    a, b = advisory_key(row), advisory_key(finding)
    return bool(a and b and a[0] == b[0] and a[1] & b[1]
                and (row["check"], row["file"]) == (finding["check"], finding["file"]))


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _alone(change):
    """One reader-changer-writer of a project's findings at a time (D-231): `own floor` and `own review` at once each
    read the file, and the second to write dropped what the first had found."""
    @functools.wraps(change)
    def held(self, name, *args, **kwargs):
        lock = self._path(name, ".lock")
        with open(os.open(lock, os.O_WRONLY | os.O_CREAT, 0o600), "w") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            return change(self, name, *args, **kwargs)
    return held


class Store:
    def __init__(self, root):
        self.root = pathlib.Path(root).resolve()
        if inside_repo(self.root):
            raise StoreError(f"store {self.root} lies inside a git repository; findings must stay outside (D-065)")
        for d in (self.root, self.root / "profiles", self.root / "findings"):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            d.chmod(0o700)

    def profiles(self):
        out = []
        for path in sorted((self.root / "profiles").glob("*.toml")):
            p = profile_mod.load(path)
            if self.root == pathlib.Path(p.repo).resolve() or pathlib.Path(p.repo).resolve() in self.root.parents:
                raise StoreError(f"store {self.root} lies inside the profiled repo {p.repo}")
            out.append(p)
        return out

    def _path(self, name, suffix):
        if not profile_mod.NAME.fullmatch(name):
            raise StoreError(f"bad project name {name!r}")
        return self.root / "findings" / f"{name}{suffix}"

    def _write(self, path, text):
        """Whole-file replace through a 0600 temp file of its own, so a crash leaves the old file or the new one, and
        two writers at once (the fast pass's cache, saved by every repo's commit) each replace a whole file."""
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, path)
        except BaseException:
            pathlib.Path(tmp).unlink(missing_ok=True)
            raise

    def findings(self, name):
        path = self._path(name, ".jsonl")
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

    def _save(self, name, rows):
        self._write(self._path(name, ".jsonl"), "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))

    @_alone
    def record(self, name, finding, reopen=False):
        """Add a finding as open, or return the one already recorded with the same id (seen again). Seen again, its
        severity and tool version follow the newest sweep (a newer advisory score or rule), its status stays, except
        that with `reopen` a fixed one is open again (D-114: the floor reports it once more)."""
        missing = [k for k in _FIELDS if k not in finding]
        if missing:
            raise StoreError(f"finding lacks {', '.join(missing)}")
        if finding["severity"] not in SEVERITIES:
            raise StoreError(f"severity {finding['severity']!r} is not one of {', '.join(SEVERITIES)}")
        if not finding["lines"] or not all(isinstance(x, str) for x in finding["lines"]):
            raise StoreError("a finding quotes its lines (principle 4)")
        rows = self.findings(name)
        fid = finding_id(finding)
        seen = next((r for r in rows if r["id"] == fid), None) or \
            next((r for r in rows if same_advisory(r, finding)), None)
        if seen is not None:
            changed = [seen.get(k) for k in ("severity", "tool_version", "lines", "advisories")]
            seen["severity"], seen["tool_version"], seen["lines"] = (finding["severity"], finding["tool_version"],
                                                                     finding["lines"])
            if "advisories" in finding:   # D-223: the id stays the first seen one; the line follows the database
                seen["advisories"] = sorted(finding["advisories"])
            changed = changed != [seen.get(k) for k in ("severity", "tool_version", "lines", "advisories")]
            if reopen and seen["status"] == "fixed":
                seen["status"], seen["reason"], changed = "open", "", True
            if changed:
                self._save(name, rows)
            return seen
        row = {k: finding[k] for k in _FIELDS}
        if "detail" in finding:
            row["detail"] = finding["detail"]
        if "advisories" in finding:
            row["advisories"] = sorted(finding["advisories"])
        row.update(id=fid, status="open", reason="", first_seen=_now())
        rows.append(row)
        self._save(name, rows)
        return row

    @_alone
    def merge_alias_splits(self, name):
        """D-223: rows stored before it may hold one advisory twice, under an alias list and a longer one. Each such
        group becomes its oldest row (by `first_seen`): its id stays and the others' ids go into its `merged` list,
        where a lookup by id still finds them. The line, advisories, severity and tool version follow the newest row;
        the answer follows the newest answer; the status and reason follow the newest answer, else an accepted row
        (a written decision), else the newest row (what the last sweep saw); the notes are joined. Returns the ids
        absorbed."""
        rows = self.findings(name)
        kept, absorbed = [], []
        for row in sorted(rows, key=lambda r: r.get("first_seen", "")):
            into = next((k for k in kept if same_advisory(k[0], row)), None)
            if into is None:
                kept.append([row])
            else:
                into.append(row)
        if all(len(group) == 1 for group in kept):
            return []
        out = []
        for group in kept:
            first, newest = group[0], group[-1]
            if len(group) > 1:
                answered = [r for r in group if r.get("verdict_date")]
                source = (max(answered, key=lambda r: r["verdict_date"]) if answered else
                          next((r for r in reversed(group) if r["status"] == "accepted"), newest))
                merged = dict(first)
                for k in ("lines", "severity", "tool_version"):
                    merged[k] = newest[k]
                merged["advisories"] = sorted(set().union(*(advisory_key(r)[1] for r in group)))
                merged["status"], merged["reason"] = source["status"], source["reason"]
                for k in ("verdict", "verdict_reason", "verdict_date", "fixed_in"):
                    merged.pop(k, None)
                    if answered and k in source:
                        merged[k] = source[k]
                notes = [n for r in group for n in (r.get("notes") or [])]
                if notes:
                    merged["notes"] = notes[-MAX_NOTES:]
                merged["merged"] = sorted({i for r in group[1:] for i in (r["id"], *r.get("merged", []))}
                                          | set(first.get("merged", [])))
                absorbed += [r["id"] for r in group[1:]]
                group = [merged]
            out.append(group[0])
        order = {r["id"]: n for n, r in enumerate(rows)}
        self._save(name, sorted(out, key=lambda r: order[r["id"]]))
        return absorbed

    @staticmethod
    def _find(rows, fid):
        """The row with id `fid`, or the one that absorbed it (D-223)."""
        return next((r for r in rows if r["id"] == fid), None) or \
            next((r for r in rows if fid in r.get("merged", ())), None)

    def _named(self, name, rows, fid):
        """The row that a letter means: by its id, or by the first digits of it, as `own letter` writes them."""
        row = self._find(rows, fid)
        if row is None and len(fid) >= SHORT:
            fits = [r for r in rows if r["id"].startswith(fid)]
            if len(fits) > 1:
                raise StoreError(f"{fid} fits {len(fits)} findings of {name}: {', '.join(r['id'] for r in fits)}")
            row = fits[0] if fits else None
        if row is None:
            raise StoreError(f"no finding {fid} for {name}")
        return row

    @_alone
    def set_status(self, name, fid, status, reason=""):
        if status not in STATUSES:
            raise StoreError(f"status {status!r} is not one of {', '.join(STATUSES)}")
        if status == "accepted" and not reason.strip():
            raise StoreError("an accepted finding needs a written reason (D-059)")
        rows = self.findings(name)
        row = self._find(rows, fid)
        if row is None:
            raise StoreError(f"no finding {fid} for {name}")
        row["status"], row["reason"] = status, reason.strip()
        self._save(name, rows)
        return row

    def set_verdict(self, name, fid, verdict, reason="", fixed_in=""):
        """`set_verdicts` for one finding; its row."""
        return self.set_verdicts(name, [fid], verdict, reason, fixed_in)[0]

    @_alone
    def set_verdicts(self, name, fids, verdict, reason="", fixed_in=""):
        """Record a project's answer to findings it was sent (D-154), one answer for all of `fids` or, when one of them
        is unknown, for none. `not-a-bug` and `accepted-risk` also accept the finding, the reason prefixed with the
        answer (D-059 needs the reason); `real` leaves the status to the next review of the fix (D-110). `fixed_in` is
        the whole hash of the commit that repairs them; an answer without one takes an earlier one back. With one an
        accepted finding is open again, its reason kept as a note: only an open one is closed by a later read, or said to
        be there still (D-292). Without one it stays accepted, for the owner may accept what is real."""
        if verdict not in VERDICTS:
            raise StoreError(f"answer {verdict!r} is not one of {', '.join(VERDICTS)}")
        if verdict != "real" and not reason.strip():
            raise StoreError(f"a {verdict} answer needs a written reason (D-059)")
        if verdict != "real" and fixed_in:
            raise StoreError(f"a commit repairs what is real, and the answer is {verdict}")
        rows, reason = self.findings(name), reason.strip() or (f"fixed in {fixed_in[:12]}" if fixed_in else "")
        found = {row["id"]: row for row in (self._named(name, rows, fid) for fid in fids)}
        for row in found.values():
            row.update(verdict=verdict, verdict_reason=reason, verdict_date=_now())
            row.pop("fixed_in", None)
            if fixed_in:
                row["fixed_in"] = fixed_in
                if row["status"] == "accepted":
                    note = {"by": "own mark", "call": "mark", "verdict": "accepted", "reason": row["reason"], "when": _now()}
                    row["notes"] = (row.get("notes") or [])[-(MAX_NOTES - 1):] + [note]
                    row["status"], row["reason"] = "open", ""
            if verdict != "real":
                row["status"], row["reason"] = "accepted", f"{verdict}: {reason}"
        self._save(name, rows)
        return list(found.values())

    @_alone
    def annotate(self, name, fid, note):
        """Add a note to a finding: another reviewer's answer to it as a hint (D-118). Its status and reason stay; only
        the owner closes a finding. The newest `MAX_NOTES` notes are kept."""
        if not isinstance(note, dict):
            raise StoreError("a note is a record (who says it, the call, the answer), not a plain text")
        rows = self.findings(name)
        row = self._find(rows, fid)
        if row is None:
            raise StoreError(f"no finding {fid} for {name}")
        row["notes"] = (row.get("notes") or [])[-(MAX_NOTES - 1):] + [note]
        self._save(name, rows)
        return row

    @_alone
    def close_unreported(self, name, tools, seen, pin):
        """D-114: mark fixed each open floor finding whose tool is in `tools` ({tool: version}, the checks of this sweep
        that ran) and whose id is not in `seen`. A reviewer finding (check `review`) is never closed here. Returns the
        ids closed."""
        rows = self.findings(name)
        closed = []
        for row in rows:
            if row["status"] == "open" and row["check"] != "review" and row["tool"] in tools and row["id"] not in seen:
                row["status"] = "fixed"
                row["reason"] = f"not reported at {pin[:12]} by {row['tool']} {tools[row['tool']]} (D-114)"
                closed.append(row["id"])
        if closed:
            self._save(name, rows)
        return closed

    @_alone
    def close_repaired(self, name, answered):
        """D-274: mark fixed the findings of `answered`, {id: (the commit of the repair, the reason)}. One that is no longer
        open, or whose repair is another commit by now, stays as it is. Returns the ids closed."""
        rows, closed = self.findings(name), []
        for row in rows:
            commit, reason = answered.get(row["id"], (None, ""))
            if commit and row["status"] == "open" and row.get("fixed_in") == commit:
                row["status"], row["reason"] = "fixed", reason
                closed.append(row["id"])
        if closed:
            self._save(name, rows)
        return closed

    def mark_sweep(self, name, when=None, pin=None, checks=None, unread=None):
        """The last sweep: when, at which pin, and per check its tool version, status and counts (T-044). A check
        whose status is `failed` or `refused` did not run; the gate counts it (D-059). `unread` counts what the scan
        left out, by reason (D-230)."""
        record = {"last_sweep": when or _now(), "pin": pin, "checks": checks or {}, "unread": dict(unread or {})}
        self._write(self._path(name, ".sweep.json"), json.dumps(record, sort_keys=True) + "\n")

    def sweep(self, name):
        """The last sweep record: `last_sweep`, `pin`, `checks`; empty before the first."""
        path = self._path(name, ".sweep.json")
        return json.loads(path.read_text()) if path.exists() else {}

    def last_sweep(self, name):
        return self.sweep(name).get("last_sweep")

    def checks_not_run(self, name):
        """Tools of the last sweep that failed or were refused, by name, and `review` when a reviewed commit is not
        covered OK (D-109). A project never swept has not run its `floor`, one never reviewed its `review` (D-231)."""
        sweep, coverage = self.sweep(name), self.review_coverage(name)
        tools = sorted(t for t, c in sweep.get("checks", {}).items() if c.get("status") in NOT_RUN)
        if not sweep:
            tools.append("floor")
        if not coverage or any(s != "OK" for s in coverage.values()):
            tools.append("review")
        return tools

    def review_dir(self, name):
        """`reviews/<name>/`, 0700: the raw event arrays and the run log of the reviewer."""
        self._path(name, "")   # validates the name
        path = self.root / "reviews" / name
        for d in (self.root / "reviews", path):
            d.mkdir(mode=0o700, exist_ok=True)
            d.chmod(0o700)
        return path

    def fuzz_dir(self, name):
        """`fuzz/<name>/`, 0700: fuzzing's logs and, per target, the reproducers of its crashes (D-122)."""
        self._path(name, "")   # validates the name
        path = self.root / "fuzz" / name
        for d in (self.root / "fuzz", path):
            d.mkdir(mode=0o700, exist_ok=True)
            d.chmod(0o700)
        return path

    def _fast_accept_rows(self):
        path = self.root / "fast_accept.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

    def fast_accepts(self):
        """{REGISTRY:NAME: reason} of the owner's package acceptances for the commit fast pass (D-126); the newest
        wins. A package's acceptance holds in every repo: it rules on a registry name."""
        return {r["key"]: r["reason"] for r in self._fast_accept_rows() if r["kind"] == "package"}

    def secret_accepts(self):
        """({(repo id, FILE:RULE, fingerprint): reason}, {FILE:RULE: when}): a secret's acceptance holds in its repo
        for its staged lines only (D-165); a row from before D-165 names no repo and is returned apart, to be named
        in a note, never to let a hit pass."""
        scoped, legacy = {}, {}
        for r in self._fast_accept_rows():
            if r["kind"] != "secret":
                continue
            if r.get("repo"):
                scoped[r["repo"], r["key"], r.get("value", "")] = r["reason"]
            else:
                legacy[r["key"]] = r["when"][:10]
        return scoped, legacy

    def accept_fast(self, kind, key, reason, repo="", value=""):
        """Append one acceptance (0600): `package` keys are REGISTRY:NAME (D-126); `secret` keys FILE:RULE with the
        repo's id and the staged lines' fingerprint (D-165)."""
        if kind not in ("package", "secret") or ":" not in key or not key.strip(":"):
            raise StoreError(f"bad {kind} key {key!r}: a package is REGISTRY:NAME, a secret FILE:RULE")
        if kind == "package" and key.split(":", 1)[0] not in ("crates.io", "pypi", "npm", "go"):
            raise StoreError(f"bad registry in {key!r}: crates.io, pypi (D-125), npm (D-141) or go (D-168)")
        if kind == "secret" and not (repo and value):
            raise StoreError(f"a secret's acceptance names its repo and its staged lines (D-165): {key!r}")
        if not reason.strip():
            raise StoreError("an acceptance needs a reason (D-126)")
        row = {"kind": kind, "key": key, "reason": reason.strip(), "when": _now()}
        if kind == "secret":
            row.update(repo=repo, value=value)
        fd = os.open(self.root / "fast_accept.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a") as handle:
            handle.write(json.dumps(row, sort_keys=True) + "\n")
        return row

    def log_fast(self, row):
        """Append one pass's counts to `fast_runs.jsonl` (0600) in one write, so commits at once in several repos
        never mix their lines (D-166): no file path, secret or package name, only the repo and the counts."""
        fd = os.open(self.root / "fast_runs.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (json.dumps(row, sort_keys=True) + "\n").encode())
        finally:
            os.close(fd)

    def fast_runs(self, since=""):
        """The run log's rows with `when` at or after `since` (an ISO time, as `_now` writes it)."""
        path = self.root / "fast_runs.jsonl"
        if not path.exists():
            return []
        rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        return [r for r in rows if r["when"] >= since]

    def fast_cache(self):
        """The fast pass's cache of registry answers that never change (D-127): {key: value}."""
        path = self.root / "fast_cache.json"
        if not path.exists():
            return {}
        try:
            data = json.loads(path.read_text())
        except (ValueError, RecursionError) as exc:
            raise StoreError(f"{path} is not JSON: {exc}") from None
        if not isinstance(data, dict):
            raise StoreError(f"{path} is not a JSON object")
        return data

    def save_fast_cache(self, cache):
        self._write(self.root / "fast_cache.json", json.dumps(cache, sort_keys=True, indent=0) + "\n")

    def log_review(self, name, row, log="log.jsonl"):
        """Append one call's row to the run log (0600); fuzzing keeps a row per target in its own, `fuzz.jsonl`
        (D-123), the added-package reader a row per package in `reader.jsonl` (D-195), the entry-points call a row per
        run in `entry.jsonl` (D-208) and the second look a row per call in `check.jsonl` (D-267); coverage reads only
        `log.jsonl`."""
        if log not in ("log.jsonl", "fuzz.jsonl", "reader.jsonl", "entry.jsonl", "check.jsonl"):
            raise StoreError(f"no review log {log!r}")
        fd = os.open(self.review_dir(name) / log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a") as handle:
            handle.write(json.dumps(row, sort_keys=True) + "\n")

    def reviews(self, name, log="log.jsonl"):
        path = self.root / "reviews" / name / log
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

    def review_coverage(self, name, model=None, unread=()):
        """{commit: status}: per commit the worst status among the calls of the latest run that covered it, each call
        read from its part's latest row, so a follow-up call (T-111, D-207) stands in for the call it completes; with
        `model`, only runs on that model count (the gate, D-171). An OK of a run in `unread` counts for nothing
        (D-257); anything worse still does."""
        runs = {}
        for row in self.reviews(name):
            if model is not None and row.get("model") != model:
                continue
            runs.setdefault(row["run"], []).append(row)
        coverage = {}
        for rows in runs.values():   # dicts keep insertion order: later runs overwrite earlier ones
            parts = {row.get("part", 0): row for row in rows}
            per_run = {}
            if len(parts) < rows[0].get("parts", 0):   # stopped before its last call: nobody saw the rest (D-231)
                per_run = dict.fromkeys(rows[0]["commits"], "INCONCLUSIVE")
            for row in parts.values():
                for commit in row["commits"]:
                    per_run[commit] = max(per_run.get(commit, "OK"), row["status"], key=REVIEW_STATUSES.index)
            if rows[0]["run"] in unread:
                per_run = {commit: status for commit, status in per_run.items() if status != "OK"}
            coverage.update(per_run)
        return coverage

    def last_review(self, name):
        rows = self.reviews(name)
        return rows[-1]["when"] if rows else None
