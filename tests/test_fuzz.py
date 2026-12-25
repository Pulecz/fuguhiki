"""Tests for fuguhiki/own/fuzz.py (T-032; D-121..D-123): the profile's targets in order, forks and empty lists refused,
bench_kit's marker before each target (busy at the start: nothing written or built; busy between: the rest stopped,
or with `wait_min` another project's busy check waited out, asked each minute on a fake clock, T-104),
the fetch with the network and the build and runs without it, a crash's reproducer copied into the store 0600 and
recorded as one finding quoting the source line the log names, and the rows in `fuzz.jsonl`. A synthetic repo and a
stub marker are built at test time; a fake runs the commands, so no cargo runs."""
import contextlib
import io
import os
import pathlib
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from fuguhiki import cli, gitrange, sandbox
from fuguhiki.own import fuzz, store

PANIC_LOG = ("INFO: Running with entropic power schedule\n"
             "thread '<unnamed>' (10) panicked at /work/tree/src/lib.rs:4:21:\n"
             "index out of bounds: the len is 9 but the index is 13\n"
             "==10== ERROR: libFuzzer: deadly signal\n"
             "stat::number_of_executed_units: 5157\nstat::average_exec_per_sec: 0\n")
CLEAN_LOG = "stat::number_of_executed_units: 7720792\nstat::average_exec_per_sec: 701890\n"


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                          env=gitrange.git_env()).stdout.decode().strip()


def make_repo(root, lockfile=True):
    repo = root / "repo"
    git(root, "init", "-q", "-b", "main", str(repo))
    (repo / "src").mkdir()
    (repo / "fuzz" / "fuzz_targets").mkdir(parents=True)
    (repo / "Cargo.toml").write_text('[package]\nname = "toy"\nversion = "0.1.0"\nedition = "2021"\n')
    (repo / "src" / "lib.rs").write_text("pub fn parse(data: &[u8]) -> Option<u8> {\n    if data.len() >= 5 {\n"
                                         "        let len = data[4] as usize;\n        return Some(data[5 + len]);\n"
                                         "    }\n    None\n}\n")
    (repo / "fuzz" / "Cargo.toml").write_text('[package]\nname = "toy-fuzz"\n')
    if lockfile:
        (repo / "fuzz" / "Cargo.lock").write_text("version = 4\n")
    for target in ("checksum", "parse"):
        (repo / "fuzz" / "fuzz_targets" / f"{target}.rs").write_text("#![no_main]\n")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "toy")
    return repo


class Fake:
    """Stands in for `fuzz._execute`: records each command and plays cargo's part on the tree copy."""

    def __init__(self, crash=(), build_exit=0, marker_after=None):
        self.calls, self.crash, self.build_exit, self.marker_after = [], set(crash), build_exit, marker_after

    def __call__(self, argv, log_path, timeout):
        command = argv[argv.index("--") + 1:]
        tree = pathlib.Path(argv[argv.index(sandbox.TREE) - 1])
        self.calls.append((command, "--share-net" in argv, "RUSTC_BOOTSTRAP" in argv))
        if command[1:3] == ["fuzz", "build"]:
            return self.build_exit
        if command[1:3] != ["fuzz", "run"]:
            return 0
        target = command[3]
        if self.marker_after:
            self.marker_after()
        if target in self.crash:
            artifacts = tree / "fuzz" / "artifacts" / target
            artifacts.mkdir(parents=True, exist_ok=True)
            (artifacts / "crash-cbcf4c91").write_bytes(b"FUZ!\x08abc")
            log_path.write_text(PANIC_LOG)
            return 1
        log_path.write_text(CLEAN_LOG)
        return 0


class Clock:
    """Stands in for `time.monotonic` and `time.sleep`: a sleep moves the clock on and may change the marker."""

    def __init__(self, on_sleep=None):
        self.now, self.sleeps, self.on_sleep = 0.0, 0, on_sleep

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds
        self.sleeps += 1
        if self.on_sleep:
            self.on_sleep(self.sleeps)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-fuzz-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.repo = make_repo(self.tmp)
        self.st = store.Store(self.tmp / "store")
        self.write_profile()
        self.marker_path = self.tmp / "bench_kit" / "tools" / "marker.py"
        self.marker_path.parent.mkdir(parents=True)
        self.marker_path.write_text("import pathlib, sys\n"
                                    "state = pathlib.Path(__file__).with_name('state').read_text()\n"
                                    "print('state ' + state)\nsys.exit(int(state))\n")
        self.set_marker(0)

    def write_profile(self, extra='fuzz_targets = ["checksum", "parse"]\n'):
        (self.st.root / "profiles" / "toy.toml").write_text(
            f'name = "toy"\nrepo = "{self.repo}"\nexposure = "local"\n{extra}')
        self.prof = self.st.profiles()[0]

    def set_marker(self, code):
        self.marker_path.with_name("state").write_text(str(code))

    def fuzz(self, fake, **kw):
        return fuzz.run(self.st, self.prof, 5, marker=self.marker_path, execute=fake, **kw)


class Targets(Base):
    def test_fork_and_empty_and_unknown_refused(self):
        with self.assertRaisesRegex(fuzz.FuzzError, "not in"):
            fuzz.targets_of(self.prof, ["nope"])
        self.assertEqual(fuzz.targets_of(self.prof, ["parse"]), ["parse"])
        self.write_profile("fuzz_targets = []\n")
        with self.assertRaisesRegex(fuzz.FuzzError, "no fuzz_targets"):
            fuzz.targets_of(self.prof)
        self.write_profile('fork = true\nfuzz_targets = ["parse"]\n')
        with self.assertRaisesRegex(fuzz.FuzzError, "D-083"):
            self.fuzz(Fake())

    def test_missing_lockfile_refused_before_any_command(self):
        shutil.rmtree(self.repo)
        self.repo = make_repo(self.tmp, lockfile=False)
        self.write_profile()
        fake = Fake()
        with self.assertRaisesRegex(fuzz.FuzzError, "Cargo.lock"):
            self.fuzz(fake)
        self.assertEqual(fake.calls, [])


class Marker(Base):
    def test_no_bench_kit_at_all_is_free_and_said(self):   # D-227
        self.assertIsNone(fuzz.find_marker([self.tmp / "absent"]))
        self.assertEqual(fuzz.machine_free(None), (0, fuzz.NO_BENCH_KIT))

    def test_the_first_bench_kit_there_is_answers(self):
        places = [self.tmp / "absent", self.tmp / "bench_kit"]
        self.assertEqual(fuzz.find_marker(places), self.marker_path)

    def test_a_bench_kit_without_its_marker_is_an_error(self):
        (self.tmp / "hollow").mkdir()
        with self.assertRaisesRegex(fuzz.FuzzError, "cannot tell whether a benchmark"):
            fuzz.machine_free(fuzz.find_marker([self.tmp / "hollow"]))

    def test_busy_at_the_start_runs_nothing(self):
        self.set_marker(4)
        fake = Fake()
        rows = self.fuzz(fake)
        self.assertEqual([(r["target"], r["status"]) for r in rows], [("checksum", fuzz.STOPPED)])
        self.assertIn("marker exit 4", rows[0]["reasons"][0])
        self.assertEqual(fake.calls, [])
        self.assertEqual(len(self.st.reviews("toy", log="fuzz.jsonl")), 1)

    def test_busy_between_targets_stops_the_rest(self):
        fake = Fake(marker_after=lambda: self.set_marker(3))
        rows = self.fuzz(fake)
        self.assertEqual([(r["target"], r["status"]) for r in rows],
                         [("checksum", fuzz.OK), ("parse", fuzz.STOPPED)])
        self.assertEqual([c[0][1:3] for c in fake.calls], [["fetch", "--locked"], ["fuzz", "build"], ["fuzz", "run"]])

    def test_busy_check_between_targets_is_waited_out(self):
        clock = Clock(on_sleep=lambda n: n == 2 and self.set_marker(0))
        fake = Fake(marker_after=lambda: self.set_marker(4))
        rows = self.fuzz(fake, wait_min=30, sleep=clock.sleep, clock=clock)
        self.assertEqual([(r["target"], r["status"]) for r in rows], [("checksum", fuzz.OK), ("parse", fuzz.OK)])
        self.assertEqual((clock.sleeps, rows[0]["waited_s"], rows[1]["waited_s"]), (2, 0, 120))

    def test_busy_check_that_outlasts_the_wait_stops_the_rest(self):
        clock = Clock()
        fake = Fake(marker_after=lambda: self.set_marker(4))
        rows = self.fuzz(fake, wait_min=3, sleep=clock.sleep, clock=clock)
        self.assertEqual([(r["target"], r["status"]) for r in rows], [("checksum", fuzz.OK), ("parse", fuzz.STOPPED)])
        self.assertEqual(clock.sleeps, 3)
        self.assertIn("marker exit 4 after 3 min of waiting", rows[1]["reasons"][0])

    def test_timed_run_stops_at_once_even_with_a_wait(self):
        clock = Clock()
        fake = Fake(marker_after=lambda: self.set_marker(3))
        rows = self.fuzz(fake, wait_min=30, sleep=clock.sleep, clock=clock)
        self.assertEqual([(r["target"], r["status"]) for r in rows], [("checksum", fuzz.OK), ("parse", fuzz.STOPPED)])
        self.assertEqual(clock.sleeps, 0)
        self.assertEqual(rows[1]["reasons"][0], "bench_kit marker exit 3: state 3")

    def test_negative_wait_refused(self):
        with self.assertRaisesRegex(fuzz.FuzzError, "wait-min"):
            self.fuzz(Fake(), wait_min=-1)

    def test_free_runs_every_target_after_one_fetch_and_build(self):
        fake = Fake()
        rows = self.fuzz(fake)
        self.assertEqual([r["status"] for r in rows], [fuzz.OK, fuzz.OK])
        self.assertEqual((rows[0]["inputs"], rows[0]["per_second"]), (7720792, 701890))
        network = [(c[0][1], c[1], c[2]) for c in fake.calls]
        self.assertEqual(network[:2], [("fetch", True, False), ("fuzz", False, True)])   # D-121: only the fetch online
        self.assertTrue(all(not online and boot for _, online, boot in network[1:]))


NEW_FUNC = "\tNEW_FUNC[1/1]: 0x5646e03fd2e0 in core::raw::jpeg_at /work/tree/crates/core/src/raw.rs:2\n"


class Place(unittest.TestCase):
    """T-102: a crash's place comes from its report, never from a NEW_FUNC line before it (blik's planted hour named
    an unrelated line of raw.rs, 50,000 lines above the panic)."""

    def setUp(self):
        self.tree = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-fuzz-place-"))
        self.addCleanup(shutil.rmtree, self.tree, ignore_errors=True)
        for rel, text in (("crates/core/src/raw.rs", "fn a() {}\nfn jpeg_at(b: &[u8]) {}\n"),
                          ("crates/core/src/decode.rs", "fn a() {}\n    unsafe { jpeg_read(p) };\n"),
                          ("fuzz/src/lib.rs", "pub fn plant(d: &[u8]) {\n    panic!(\"planted crash\");\n}\n")):
            (self.tree / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.tree / rel).write_text(text)

    def finding(self, log, kind="crash"):
        return fuzz.to_finding("image_svg", kind, log, self.tree, "cargo-fuzz 0.13", "crash-1", "abc")

    def test_a_panic_in_the_fuzz_crate_takes_its_stack_frame(self):
        log = (NEW_FUNC + "#54295662\tREDUCE cov: 3571\n"
               "thread '<unnamed>' (10) panicked at src/lib.rs:2:5:\nplanted crash\n"
               "==10== ERROR: libFuzzer: deadly signal\n"
               "    #0 0x5646e0293b04 in __sanitizer_print_stack_trace (/work/tree/fuzz/target/x86_64/release/"
               "image_svg+0x7a9b04)\n"
               "    #16 0x5646e02c469f in blik_fuzz::plant /work/tree/fuzz/src/lib.rs:2:5\n")
        found = self.finding(log)
        self.assertEqual((found["file"], found["lines"]), ("fuzz/src/lib.rs", ['panic!("planted crash");']))
        self.assertEqual(found["detail"]["place"], "fuzz/src/lib.rs:2")

    def test_a_c_library_crash_takes_the_first_frame_in_the_tree(self):
        log = (NEW_FUNC + "==10==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000010\n"
               "    #0 0x7f00 in jpeg_read_header (/usr/lib/libjpeg.so.8+0x1234)\n"
               "    #1 0x5600 in core::decode::open /work/tree/crates/core/src/decode.rs:2:14\n"
               "SUMMARY: AddressSanitizer: SEGV (/usr/lib/libjpeg.so.8+0x1234) in jpeg_read_header\n")
        found = self.finding(log)
        self.assertEqual((found["file"], found["detail"]["place"]), ("crates/core/src/decode.rs", "crates/core/src/decode.rs:2"))

    def test_a_report_with_no_frame_in_the_tree_names_the_target(self):
        log = NEW_FUNC + "==10== ERROR: libFuzzer: timeout after 10 seconds\n"
        found = self.finding(log, kind="timeout")
        self.assertEqual((found["file"], found["detail"]["place"]), ("fuzz/fuzz_targets/image_svg.rs", ""))


class Crash(Base):
    def test_crash_is_a_finding_with_its_reproducer_in_the_store(self):
        rows = self.fuzz(Fake(crash={"parse"}))
        self.assertEqual([r["status"] for r in rows], [fuzz.OK, fuzz.CRASH])
        found = self.st.findings("toy")
        self.assertEqual(len(found), 1)
        self.assertEqual([found[0][k] for k in ("check", "severity", "file", "lines", "status")],
                         ["fuzz", "HIGH", "src/lib.rs", ["return Some(data[5 + len]);"], "open"])
        self.assertEqual(found[0]["detail"]["place"], "src/lib.rs:4")
        self.assertNotIn("/work/tree", found[0]["detail"]["message"])
        kept = self.st.fuzz_dir("toy") / "parse" / "crash-cbcf4c91"
        self.assertEqual((kept.read_bytes(), kept.stat().st_mode & 0o777), (b"FUZ!\x08abc", 0o600))
        self.assertEqual(rows[1]["finding_id"], found[0]["id"])
        self.assertEqual([r["status"] for r in self.st.reviews("toy", log="fuzz.jsonl")], [fuzz.OK, fuzz.CRASH])

    def test_same_line_again_is_the_same_finding(self):
        self.fuzz(Fake(crash={"parse"}))
        self.fuzz(Fake(crash={"parse"}))
        self.assertEqual(len(self.st.findings("toy")), 1)

    def test_build_failure_stops_loudly(self):
        with self.assertRaisesRegex(fuzz.FuzzError, "cargo build exit 101"):
            self.fuzz(Fake(build_exit=101))

    def test_crash_on_the_first_input_is_not_fuzzed(self):
        """T-107: libarchive's 2026-11-27 shape, a panic on libFuzzer's first input (the empty one) after 1 unit."""
        class FirstInput(Fake):
            def __call__(self, argv, log_path, timeout):
                code = super().__call__(argv, log_path, timeout)
                if code == 1:
                    log_path.write_text(PANIC_LOG.replace("units: 5157", "units: 1"))
                return code
        rows = self.fuzz(FirstInput(crash={"parse"}))
        self.assertEqual([(r["target"], r["fuzzed"]) for r in rows], [("checksum", True), ("parse", False)])
        self.assertEqual(rows[1]["reasons"], ["crash: 1 reproducer(s)", fuzz.NOT_FUZZED])
        self.assertEqual(len(self.st.findings("toy")), 1)   # the finding is still filed

    def test_crash_after_many_inputs_is_fuzzed(self):
        rows = self.fuzz(Fake(crash={"parse"}))
        self.assertEqual([r["fuzzed"] for r in rows], [True, True])
        self.assertNotIn(fuzz.NOT_FUZZED, rows[1]["reasons"])

    def test_exit_without_reproducer_is_an_error(self):
        def broken(argv, log_path, timeout):
            return 1 if "run" in argv else 0
        rows = self.fuzz(broken)
        self.assertEqual(rows[0]["status"], fuzz.ERROR)
        self.assertEqual(self.st.findings("toy"), [])


class Stop(Base):
    """T-108: a SIGTERM or Ctrl-C during a run leaves a STOPPED row and no scratch copy, and puts the handler back."""

    def stop_at(self, step, how=lambda: os.kill(os.getpid(), signal.SIGTERM)):
        """A fake that plays cargo's part until `step` ("build" or a target), then stops the run there."""
        seen = {}
        base = Fake()

        def fake(argv, log_path, timeout):
            seen["scratch"] = pathlib.Path(argv[argv.index(sandbox.TREE) - 1]).parent
            command = argv[argv.index("--") + 1:]
            if command[1:3] == ["fuzz", "build"] and step == "build" or command[3:4] == [step]:
                how()
            return base(argv, log_path, timeout)
        return fake, seen

    def test_sigterm_during_a_target(self):
        before = signal.getsignal(signal.SIGTERM)
        fake, seen = self.stop_at("parse")
        rows = self.fuzz(fake)
        self.assertEqual([(r["target"], r["status"]) for r in rows], [("checksum", fuzz.OK), ("parse", fuzz.STOPPED)])
        self.assertEqual(rows[1]["reasons"], ["stopped by SIGTERM during parse"])
        self.assertEqual([r["status"] for r in self.st.reviews("toy", log="fuzz.jsonl")], [fuzz.OK, fuzz.STOPPED])
        self.assertFalse(seen["scratch"].exists())
        self.assertIs(signal.getsignal(signal.SIGTERM), before)

    def test_sigterm_during_the_build(self):
        fake, seen = self.stop_at("build")
        rows = self.fuzz(fake)
        self.assertEqual([(r["target"], r["status"]) for r in rows], [("checksum", fuzz.STOPPED)])
        self.assertEqual(rows[0]["reasons"], ["stopped by SIGTERM during the tree copy, fetch and build"])
        self.assertFalse(seen["scratch"].exists())

    def test_ctrl_c_is_a_stop_too(self):
        def interrupt():
            raise KeyboardInterrupt
        fake, seen = self.stop_at("checksum", how=interrupt)
        rows = self.fuzz(fake)
        self.assertEqual(rows[-1]["reasons"], ["stopped by SIGINT during checksum"])
        self.assertFalse(seen["scratch"].exists())

    def test_execute_takes_its_child_group_with_it(self):
        """A real child that says it is up; the SIGTERM comes once the log shows it, and the child is gone after."""
        log_path = self.tmp / "child.log"
        old = signal.signal(signal.SIGTERM, fuzz._raise_stopped)
        self.addCleanup(signal.signal, signal.SIGTERM, old)
        up = threading.Event()

        def stop_when_up():
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if log_path.exists() and "up " in log_path.read_text():
                    up.set()
                    os.kill(os.getpid(), signal.SIGTERM)
                    return
                time.sleep(0.01)
        watcher = threading.Thread(target=stop_when_up)
        watcher.start()
        with self.assertRaises(fuzz.Stopped):
            fuzz._execute(["/bin/sh", "-c", "echo up $$; exec sleep 30"], log_path, 60)
        watcher.join()
        self.assertTrue(up.is_set())
        child = int(log_path.read_text().split()[1])
        with self.assertRaises(ProcessLookupError):
            os.kill(child, 0)


class Argv(Base):
    def test_fetch_online_build_offline(self):
        tree, home = self.tmp / "t", self.tmp / "h"
        tree.mkdir()
        home.mkdir()
        fetch = sandbox.cargo_argv(tree, home, ["cargo", "fetch"], network=True)
        build = sandbox.cargo_argv(tree, home, ["cargo", "fuzz", "build"])
        self.assertIn("--share-net", fetch)
        self.assertNotIn("RUSTC_BOOTSTRAP", fetch)
        self.assertNotIn("--share-net", build)
        self.assertEqual(build[build.index("RUSTC_BOOTSTRAP") + 1], "1")
        self.assertEqual(build[build.index("CARGO_NET_OFFLINE") + 1], "true")
        self.assertNotIn("/run/systemd/resolve", build)
        self.assertEqual(build[-4:], ["--", "cargo", "fuzz", "build"])

    def test_each_run_uses_value_profile(self):
        """D-173: without it a 3-byte entry check went unfound in 60 s (C-15, T-062)."""
        fake = Fake()
        self.fuzz(fake)
        runs = [command for command, _, _ in fake.calls if command[1:3] == ["fuzz", "run"]]
        self.assertTrue(runs)
        for command in runs:
            flags = command[command.index("--") + 1:]
            self.assertIn("-use_value_profile=1", flags)
            self.assertIn("-max_total_time=5", flags)


class Cli(Base):
    def main(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["own", "fuzz", "--profile", "toy", "--store", str(self.st.root), *extra])
        return code, out.getvalue(), err.getvalue()

    def test_plan_runs_nothing(self):
        code, out, _ = self.main("--seconds", "60", "--plan")
        self.assertEqual(code, 0)
        self.assertIn("2 target(s) (checksum, parse), 60 s each", out)
        self.assertEqual(self.st.reviews("toy", log="fuzz.jsonl"), [])

    def test_wait_min_reaches_the_run_and_the_plan(self):
        code, out, _ = self.main("--seconds", "60", "--wait-min", "30", "--plan")
        self.assertEqual(code, 0)
        self.assertIn("a busy check waited out up to 30 min", out)
        rows = [{"target": "parse", "status": fuzz.OK, "reasons": [], "inputs": 9, "per_second": 9, "seconds": 5,
                 "waited_s": 120, "pin": "0" * 40}]
        with mock.patch.object(fuzz, "run", return_value=rows) as run:
            code, out, _ = self.main("--seconds", "5", "--target", "parse", "--wait-min", "30")
        self.assertEqual((code, run.call_args.kwargs["wait_min"]), (0, 30))
        self.assertIn("parse: OK; 9 inputs, 9 a second, 5 s; waited 2 min first", out)

    def test_refusals(self):
        code, _, err = self.main("--seconds", "5", "--target", "nope", "--plan")
        self.assertEqual(code, 2)
        self.assertIn("not in toy's fuzz_targets", err)

    def test_crash_printed_as_counts_and_id(self):
        rows = [{"target": "parse", "status": fuzz.CRASH, "reasons": ["crash: 1 reproducer(s)"], "inputs": 5157,
                 "per_second": 0, "seconds": 1, "finding_id": "abcd", "pin": "0" * 40}]
        with mock.patch.object(fuzz, "run", return_value=rows):
            code, out, _ = self.main("--seconds", "5", "--target", "parse")
        self.assertEqual(code, 1)
        self.assertIn("parse: CRASH (crash: 1 reproducer(s)); 5,157 inputs", out)
        self.assertIn("finding abcd", out)
        self.assertNotIn("index out of bounds", out)

    def test_last_line_counts_the_fuzzed_targets(self):
        rows = [{"target": "checksum", "status": fuzz.OK, "reasons": [], "inputs": 9, "per_second": 9, "seconds": 5,
                 "fuzzed": True, "pin": "0" * 40},
                {"target": "parse", "status": fuzz.CRASH, "reasons": ["crash: 1 reproducer(s)", fuzz.NOT_FUZZED],
                 "inputs": 1, "per_second": 0, "seconds": 0, "finding_id": "abcd", "fuzzed": False, "pin": "0" * 40}]
        with mock.patch.object(fuzz, "run", return_value=rows):
            code, out, _ = self.main("--seconds", "5")
        self.assertEqual(code, 1)
        self.assertIn("parse: CRASH (crash: 1 reproducer(s); not fuzzed: the target stopped on its first input)", out)
        self.assertIn("toy at 000000000000: 2 of 2 target(s) reached, 1 fuzzed", out)


class Hostile(Base):
    """D-234: a crate's build script or the fuzzed code can write anything into the tree and print anything."""

    def setUp(self):
        super().setUp()
        self.secret = self.tmp / "id_rsa"
        self.secret.write_text("line one\nPRIVATE KEY\n")

    def run_with(self, plant, log=PANIC_LOG):
        def execute(argv, log_path, timeout):
            if argv[argv.index("--") + 2:][:2] == ["fuzz", "run"]:
                plant(pathlib.Path(argv[argv.index(sandbox.TREE) - 1]))
                log_path.write_text(log)
                return 1
            return 0
        [row] = self.fuzz(execute, wanted=["parse"])
        kept = [p for p in self.st.fuzz_dir("toy").rglob("*") if p.is_file() and p.suffix != ".log"]
        return row, kept

    def artifacts(self, tree):
        path = tree / "fuzz" / "artifacts" / "parse"
        path.mkdir(parents=True)
        return path

    def test_a_reproducer_that_is_a_link_is_not_copied(self):
        row, kept = self.run_with(lambda tree: (self.artifacts(tree) / "crash-x").symlink_to(self.secret))
        self.assertEqual((row["status"], kept), (fuzz.ERROR, []))
        self.assertIn("not a plain file", row["reasons"][0])

    def test_an_artifacts_directory_that_is_a_link_is_not_read(self):
        away = self.tmp / "away" / "parse"
        away.mkdir(parents=True)
        (away / "crash-x").write_text("secret")
        row, kept = self.run_with(lambda tree: (tree / "fuzz" / "artifacts").symlink_to(away.parent))
        self.assertEqual((row["status"], kept), (fuzz.ERROR, []))

    def test_a_pipe_or_a_huge_reproducer_does_not_hold_the_run(self):
        row, _ = self.run_with(lambda tree: os.mkfifo(self.artifacts(tree) / "crash-x"))
        self.assertEqual(row["status"], fuzz.ERROR)
        with mock.patch.object(fuzz, "REPRODUCER_MAX", 4):
            row, kept = self.run_with(lambda tree: (self.artifacts(tree) / "crash-x").write_bytes(b"12345"))
        self.assertEqual((row["status"], kept), (fuzz.ERROR, []))

    def test_a_directory_in_place_of_a_reproducer_is_refused_and_no_descriptor_stays_open(self):
        before = len(os.listdir("/proc/self/fd"))
        row, kept = self.run_with(lambda tree: (self.artifacts(tree) / "crash-x").mkdir())
        self.assertEqual((row["status"], kept), (fuzz.ERROR, []))
        self.assertIn("not a plain file", row["reasons"][0])
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_the_quoted_line_comes_from_the_tree_only(self):
        def swap(tree):
            (tree / "src" / "lib.rs").unlink()
            (tree / "src" / "lib.rs").symlink_to(self.secret)
            (self.artifacts(tree) / "crash-x").write_bytes(b"x")
        for log in (PANIC_LOG.replace("src/lib.rs:4", f"../../../../../../..{self.secret}:2"),
                    PANIC_LOG.replace("src/lib.rs:4", f"{self.secret}:2"), PANIC_LOG.replace("lib.rs:4", "lib.rs:2")):
            with self.subTest(log=log.splitlines()[1]):
                self.run_with(swap, log)
                self.assertNotIn("PRIVATE", (self.st.root / "findings" / "toy.jsonl").read_text())

    def test_a_log_keeps_its_two_ends(self):
        log_path = self.tmp / "big.log"
        with mock.patch.object(fuzz, "LOG_HALF", 100_000):
            code = fuzz._execute(["/usr/bin/python", "-c", "print('first')\nfor i in range(200000): print('noise', i)\n"
                                  "print('stat::number_of_executed_units: 7')"], log_path, 60)
        text = log_path.read_text()
        self.assertEqual(code, 0)
        self.assertLess(len(text), 400_000)
        self.assertTrue(text.startswith("first"))
        self.assertIn("bytes left out by fuguhiki", text)
        self.assertEqual(fuzz.stats(text)["inputs"], 7)

    def test_a_log_that_cannot_be_written_is_said(self):
        with mock.patch.object(fuzz, "_keep_ends", side_effect=OSError("No space left on device")):
            with self.assertRaisesRegex(fuzz.FuzzError, "No space left"):
                fuzz._execute(["/bin/sh", "-c", "echo x"], self.tmp / "full.log", 60)

    def test_the_fetch_starts_outside_the_tree(self):
        """cargo reads `.cargo/config.toml` from its working directory up; its `build.rustc` names a program to run."""
        tree, home = self.tmp / "t", self.tmp / "h"
        tree.mkdir()
        home.mkdir()
        fetch = sandbox.cargo_argv(tree, home, ["cargo", "fetch"], network=True)
        self.assertEqual(fetch[fetch.index("--chdir") + 1], "/work")
        build = sandbox.cargo_argv(tree, home, ["cargo", "fuzz", "build"])
        self.assertEqual(build[build.index("--chdir") + 1], sandbox.TREE)
        fake = Fake()
        self.fuzz(fake)
        self.assertEqual(fake.calls[0][0][-1], f"{sandbox.TREE}/fuzz/Cargo.toml")

    def test_a_fixed_crash_that_comes_back_is_open_again(self):
        self.fuzz(Fake(crash=["parse"]))
        [finding] = self.st.findings("toy")
        self.st.set_status("toy", finding["id"], "fixed", "in abc")
        self.fuzz(Fake(crash=["parse"]))
        self.assertEqual([f["status"] for f in self.st.findings("toy")], ["open"])


class Digits(unittest.TestCase):
    def test_a_number_without_end_in_the_log(self):   # D-235
        got = fuzz.stats("stat::number_of_executed_units: " + "9" * 5000 + "\nstat::average_exec_per_sec:     12\n")
        self.assertEqual(got["per_second"], 12)
        self.assertLess(got["inputs"], 10 ** 18)


if __name__ == "__main__":
    unittest.main()
