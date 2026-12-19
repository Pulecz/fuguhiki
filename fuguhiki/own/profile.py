"""A project's profile (DESIGN 11, D-066, D-080): one TOML file per project in the private store, written by the
owner. Strict: an unknown key, a missing key or a wrong type stops with the file and the reason (fail loudly).

    name = "example"                  # equals the file name without .toml
    repo = "/home/user/src/example"
    exposure = "network"              # public_release_standard D-022: local | strangers-input | network
    fork = false                      # a fork gets its whole code checked (D-061)
    entry_points = ["src/server.rs"]  # listeners, parsers of strangers' files, subprocess calls
    fuzz_targets = ["parse"]          # the project's cargo-fuzz targets in fuzz/ (D-122; default none)
    sweep = true                      # in `own sweep`'s fleet (D-115; default false)
    pin = "main"                      # the ref the sweep follows (default HEAD)
    review_from = "<commit>"          # it and its ancestors are not reviewed by a sweep (default: none)
    prototype_repo = "/home/user/src/old"                   # a rewrite's prototype (D-116; default: this repo)
    prototype_ref = "old-prototype-final"                   # the prototype's tag (default: none)
    pack = "installer"                # fuguhiki/packs/<pack>/checklist.md added to the review prompt (D-190; default none)
    sinks = [{text = "Raw(", under = "src/pages"}]   # call sites `own review --entry-points` reads (D-209; default none)
    unbuilt_lockfiles = ["spikes"]    # lockfiles nothing builds: out of the dependency scan only (D-224; default none)
"""
import dataclasses
import pathlib
import re
import tomllib

EXPOSURES = ("local", "strangers-input", "network")
NAME = re.compile(r"[a-z0-9][a-z0-9_.-]*")


class ProfileError(ValueError):
    """A profile file that cannot be used as written."""


@dataclasses.dataclass
class Profile:
    name: str
    repo: str
    exposure: str
    fork: bool = False
    entry_points: list = dataclasses.field(default_factory=list)
    fuzz_targets: list = dataclasses.field(default_factory=list)
    sweep: bool = False
    pin: str = "HEAD"
    review_from: str = ""
    prototype_repo: str = ""
    prototype_ref: str = ""
    pack: str = ""
    sinks: list = dataclasses.field(default_factory=list)
    unbuilt_lockfiles: list = dataclasses.field(default_factory=list)


_TYPES = {"name": str, "repo": str, "exposure": str, "fork": bool, "entry_points": list, "fuzz_targets": list,
          "sweep": bool, "pin": str, "review_from": str, "prototype_repo": str, "prototype_ref": str,
          "pack": str, "sinks": list, "unbuilt_lockfiles": list}
_REQUIRED = ("name", "repo", "exposure")
SINK_KEYS = ("text", "under")


def load(path):
    path = pathlib.Path(path)
    try:
        data = tomllib.loads(path.read_text())
    except (tomllib.TOMLDecodeError, RecursionError) as exc:  # RecursionError: deep nesting (Python KB, ingest.md)
        raise ProfileError(f"{path}: not valid TOML: {exc}") from None
    unknown = sorted(set(data) - set(_TYPES))
    if unknown:
        raise ProfileError(f"{path}: unknown key(s) {', '.join(unknown)}")
    for key in _REQUIRED:
        if key not in data:
            raise ProfileError(f"{path}: missing key {key!r}")
    for key, value in data.items():
        if not isinstance(value, _TYPES[key]):
            raise ProfileError(f"{path}: {key} must be {_TYPES[key].__name__}, not {type(value).__name__}")
    for key in ("entry_points", "fuzz_targets"):
        if not all(isinstance(v, str) for v in data.get(key, [])):
            raise ProfileError(f"{path}: {key} must be a list of strings")
    if not NAME.fullmatch(data["name"]) or data["name"] != path.stem:
        raise ProfileError(f"{path}: name {data['name']!r} must be lowercase and equal the file name")
    if data["exposure"] not in EXPOSURES:
        raise ProfileError(f"{path}: exposure {data['exposure']!r} is not one of {', '.join(EXPOSURES)}")
    if not data.get("pin", "HEAD").strip():
        raise ProfileError(f"{path}: pin must name a ref or commit")
    if data.get("prototype_repo") and not pathlib.Path(data["prototype_repo"]).is_absolute():
        raise ProfileError(f"{path}: prototype_repo must be an absolute path")
    if data.get("pack") and not NAME.fullmatch(data["pack"]):
        raise ProfileError(f"{path}: pack {data['pack']!r} must be a pack directory name")
    if not pathlib.Path(data["repo"]).is_absolute():
        raise ProfileError(f"{path}: repo must be an absolute path")
    data["sinks"] = [_sink(path, item) for item in data.get("sinks", [])]
    data["unbuilt_lockfiles"] = [_unbuilt(path, item) for item in data.get("unbuilt_lockfiles", [])]
    return Profile(**data)


def _unbuilt(path, item):
    """One `unbuilt_lockfiles` entry (D-224): a directory or a lockfile of the repository, relative to its root,
    returned without a trailing slash."""
    if not isinstance(item, str) or not item.strip("/").strip():
        raise ProfileError(f"{path}: each unbuilt_lockfiles entry must be a non-empty path such as \"spikes\"")
    if item.startswith("/") or ".." in item.split("/"):
        raise ProfileError(f"{path}: unbuilt_lockfiles entry {item!r} must be a path inside the repository, "
                           "without '..'")
    return item.rstrip("/")


def _sink(path, item):
    """One `sinks` entry (D-209): a table of a fixed `text`, one line long, and an optional `under`, a directory of the
    repository relative to its root; returned with `under` always set, without a trailing slash."""
    if not isinstance(item, dict):
        raise ProfileError(f"{path}: each sink must be a table such as {{text = \"Raw(\", under = \"src/pages\"}}")
    unknown = sorted(set(item) - set(SINK_KEYS))
    if unknown:
        raise ProfileError(f"{path}: unknown key(s) in a sink: {', '.join(unknown)}")
    text, under = item.get("text"), item.get("under", "")
    if not isinstance(text, str) or not text.strip() or "\n" in text or "\r" in text:
        raise ProfileError(f"{path}: a sink's text must be a non-empty string of one line")
    if not isinstance(under, str):
        raise ProfileError(f"{path}: a sink's under must be str, not {type(under).__name__}")
    if under.startswith("/") or ".." in under.split("/"):
        raise ProfileError(f"{path}: a sink's under {under!r} must be a path inside the repository, without '..'")
    return {"text": text, "under": under.rstrip("/")}
