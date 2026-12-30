"""Tests for fuguhiki/own/sweep.py and `own sweep` (T-030, D-115): the range that covers every commit not covered OK
(linear, a merge, a gap in the middle, `review_from`, nothing to do, the whole tree), the fleet and its order, a fork
without `review_from` left to the floor, a range held after an INCONCLUSIVE run and retried when named, the budget
(deferred, never fits), an ERROR call stopping the rest, and the command run without `--review` calling nothing. Synthetic
repos are built at test time; the floor is faked and the reviewer is a stub, so no tool or model runs."""
import argparse
import contextlib
import fcntl
import io
import pathlib
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from fuguhiki import cli, gitrange, invoke
from fuguhiki.own import floor, profile, review, store, sweep

MODEL = "claude-sonnet-5-5"


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                          env=gitrange.git_env()).stdout.decode().strip()


def commit(repo, name):
    (repo / f"{name}.py").write_text(f"def {name}():\n    return 1\n")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", name)
    return git(repo, "rev-parse", "HEAD")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-sweep-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.repo = self.tmp / "repo"
        git(self.tmp, "init", "-q", "-b", "main", str(self.repo))
        self.c = [commit(self.repo, f"c{i}") for i in range(1, 5)]
        self.st = store.Store(self.tmp / "store")

    def write_profile(self, name, exposure="local", fork=False, extra=""):
        (self.st.root / "profiles" / f"{name}.toml").write_text(
            f'name = "{name}"\nrepo = "{self.repo}"\nexposure = "{exposure}"\nfork = {str(fork).lower()}\n{extra}')

    def log(self, name, commits, status, head=None, whole=False, base="b", run="r1"):
        self.st.log_review(name, {"run": run, "head": head or self.c[-1], "base": base, "whole": whole,
                                  "commits": commits, "status": status, "when": "t"})


class Pending(Base):
    def test_linear_from_the_newest_covered(self):
        base, todo = sweep.pending(self.repo, {self.c[0]: "OK", self.c[1]: "OK"}, self.c[3])
        self.assertEqual((base, todo), (self.c[1], self.c[2:]))

    def test_all_covered_is_nothing(self):
        self.assertEqual(sweep.pending(self.repo, dict.fromkeys(self.c, "OK"), self.c[3])[1], [])

    def test_nothing_covered_is_the_whole_tree(self):
        self.assertEqual(sweep.pending(self.repo, {}, self.c[3]), (None, self.c))

    def test_a_gap_in_the_middle_moves_the_base_below_it(self):
        coverage = {self.c[0]: "OK", self.c[1]: "INCONCLUSIVE", self.c[2]: "OK"}
        self.assertEqual(sweep.pending(self.repo, coverage, self.c[3]), (self.c[0], [self.c[1], self.c[3]]))

    def test_merge_covers_the_side_branch(self):
        git(self.repo, "checkout", "-q", "-b", "side", self.c[1])
        side = commit(self.repo, "s1")
        git(self.repo, "checkout", "-q", "main")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "merge", "-q", "--no-ff", "-m", "m", "side")
        merge = git(self.repo, "rev-parse", "HEAD")
        base, todo = sweep.pending(self.repo, dict.fromkeys(self.c, "OK"), merge)
        self.assertEqual(base, self.c[3])
        self.assertEqual(set(todo), {side, merge})
        self.assertTrue(set(todo) <= set(gitrange.commits(self.repo, base, merge)))

    def test_review_from_excludes_it_and_its_ancestors(self):
        self.assertEqual(sweep.pending(self.repo, {}, self.c[3], self.c[1]), (self.c[1], self.c[2:]))

    def test_review_from_off_the_history_is_refused(self):
        git(self.repo, "checkout", "-q", "-b", "other", self.c[0])
        other = commit(self.repo, "o1")
        with self.assertRaises(sweep.SweepError):
            sweep.pending(self.repo, {}, self.c[3], other)


class Plan(Base):
    def test_fleet_takes_sweep_true_most_exposed_first(self):
        self.write_profile("aaa", "local", extra="sweep = true\n")
        self.write_profile("bbb", "network", extra="sweep = true\n")
        self.write_profile("ccc", "strangers-input", extra="sweep = true\n")
        self.write_profile("ddd", "network")
        self.assertEqual([p.name for p in sweep.fleet(self.st)], ["bbb", "ccc", "aaa"])

    def test_profile_keys_are_strict(self):
        self.write_profile("bad", extra='sweep = "yes"\n')
        with self.assertRaises(profile.ProfileError):
            self.st.profiles()
        self.write_profile("bad", extra='pin = " "\n')
        with self.assertRaises(profile.ProfileError):
            self.st.profiles()

    def test_fork_without_review_from_is_floor_only(self):
        self.write_profile("fk", fork=True, extra='sweep = true\npin = "main"\n')
        item = sweep.plan(self.st, self.st.profiles()[0])
        self.assertIn("floor only", item.note)
        self.assertEqual(item.head, self.c[-1])

    def test_held_after_inconclusive_not_after_error(self):
        self.write_profile("p", extra="sweep = true\n")
        prof = self.st.profiles()[0]
        self.log("p", self.c, "INCONCLUSIVE", whole=True, base=gitrange.empty_tree(self.repo))
        item = sweep.plan(self.st, prof)
        self.assertEqual((item.base, item.held, item.calls), (None, True, 1))
        self.assertGreater(item.estimate, 0)
        self.assertIn("prompts only: no --model, reads unknown", sweep.summary_line(item))
        self.log("p", self.c, "ERROR", whole=True, base=gitrange.empty_tree(self.repo), run="r2")
        self.assertFalse(sweep.plan(self.st, prof).held)

    def test_estimate_from_the_model_s_logged_calls(self):
        """T-086: a model with logged calls is sized by their median `in` a call; another model, or none, by its
        prompts alone, and the line says so."""
        self.write_profile("p", extra="sweep = true\n")
        prof = self.st.profiles()[0]
        for tokens, seconds in ((900_000, 300), (1_100_000, 340), (5_000_000, 400)):
            self.st.log_review("q", {"run": "rq", "model": MODEL, "seconds": seconds, "commits": [], "status": "OK",
                                     "tokens": {"input": 0, "cache_read": tokens - 100_000, "cache_write": 100_000,
                                                "output": 20_000}})
        item = sweep.plan(self.st, prof, MODEL)
        self.assertEqual(item.estimate, 1_100_000 * item.calls)
        self.assertIn(f"measured on 3 logged range call(s) of {MODEL}, ~{340 * item.calls / 60:.0f} min wall",
                      sweep.summary_line(item))
        other = sweep.plan(self.st, prof, "claude-opus-5-5")
        self.assertLess(other.estimate, 1_100_000)
        self.assertIn("no logged run of claude-opus-5-5, reads unknown", sweep.summary_line(other))

    def test_covered_is_nothing_to_do(self):
        self.write_profile("p", extra="sweep = true\n")
        self.log("p", self.c, "OK")
        self.assertIn("covered OK", sweep.plan(self.st, self.st.profiles()[0]).note)


def item(name, estimate, held=False):
    prof = profile.Profile(name=name, repo="/x", exposure="local")
    return sweep.Item(prof, "h", "b", ["c"], 1, estimate, held=held)


def row(status, tokens_in=1000):
    return {"status": status, "verdict": "CLEAN", "findings": {},
            "tokens": {"input": tokens_in, "cache_read": 0, "cache_write": 0, "output": 1}}


class ReviewPart(unittest.TestCase):
    def outcomes(self, items, runs, budget=300_000, retry=()):
        with mock.patch.object(review, "run", side_effect=runs) as run:
            spent, results = sweep.review_part(None, items, MODEL, budget, retry)
        return spent, [(i.prof.name, o) for i, o, _ in results], run.call_count, results

    def test_budget_defers_and_never_fits(self):
        spent, out, calls, results = self.outcomes(
            [item("a", 200_000), item("b", 200_000), item("c", 400_000)], [[row("OK", 180_000)]])
        self.assertEqual(out, [("a", "ran"), ("b", "deferred"), ("c", "never fits")])
        self.assertEqual((spent, calls), (180_000, 1))
        self.assertTrue(sweep.failed(results))             # never fits needs a person
        self.assertFalse(sweep.failed(results[:2]))        # deferred alone does not

    def test_error_stops_the_rest(self):
        _, out, calls, _ = self.outcomes([item("a", 10), item("b", 10)], [[row("ERROR")]])
        self.assertEqual((out, calls), ([("a", "ran"), ("b", "stopped")], 1))

    def test_held_runs_only_when_named(self):
        _, out, calls, _ = self.outcomes([item("a", 10, held=True)], [])
        self.assertEqual((out, calls), ([("a", "held")], 0))
        _, out, calls, _ = self.outcomes([item("a", 10, held=True)], [[row("OK")]], retry=("a",))
        self.assertEqual((out, calls), ([("a", "ran")], 1))


def fake_floor(repo, pin, cache, own=False, unbuilt=()):
    return gitrange.resolve(repo, pin), [], [floor.Check("shellcheck", "1.0", status="nothing")]


class Command(Base):
    def args(self, **kw):
        base = {"review": False, "model": None, "budget": 300_000, "retry": [], "timeout": 30,
                "store": str(self.st.root)}
        return argparse.Namespace(**dict(base, **kw))

    def run_cli(self, **kw):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(floor, "run", fake_floor), mock.patch.object(review, "run") as run, \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli._sweep(self.args(**kw))
        return rc, out.getvalue(), err.getvalue(), run.call_count

    def test_plan_calls_nothing(self):
        self.write_profile("p", extra="sweep = true\n")
        rc, out, _, calls = self.run_cli()
        self.assertEqual((rc, calls), (0, 0))
        self.assertIn("p: whole tree at", out)
        self.assertIn("nothing called", out)
        self.assertEqual(self.st.sweep("p")["pin"], self.c[-1])

    def test_usage_errors(self):
        self.write_profile("p", extra="sweep = true\n")
        self.assertEqual(self.run_cli(review=True)[0], 2)               # no model
        self.assertEqual(self.run_cli(retry=["nope"])[0], 2)            # not in the fleet
        self.write_profile("p")
        self.assertEqual(self.run_cli()[0], 2)                          # empty fleet

    def test_review_runs_within_budget(self):
        self.write_profile("p", extra="sweep = true\n")
        out = io.StringIO()
        with mock.patch.object(floor, "run", fake_floor), \
                mock.patch.object(review, "run", return_value=[row(invoke.OK, 5000)]) as run, \
                contextlib.redirect_stdout(out):
            rc = cli._sweep(self.args(review=True, model=MODEL))
        self.assertEqual((rc, run.call_count), (0, 1))
        self.assertIn("spent: 5,000 of 300,000", out.getvalue())

    def test_a_sweep_reviews_nothing_beside_another_run(self):
        """T-243, D-293: its floor and its plan make no call and run; between two reviews nobody else gets in."""
        self.write_profile("p", extra="sweep = true\n")
        with open(self.st.root / "claude.lock", "w") as other:
            fcntl.flock(other, fcntl.LOCK_EX)
            rc, out, err, calls = self.run_cli(review=True, model=MODEL)
        self.assertEqual((rc, calls), (2, 0))
        self.assertIn("review plan:", out)
        self.assertIn("no call made: another run is making calls now", err)


if __name__ == "__main__":
    unittest.main()
