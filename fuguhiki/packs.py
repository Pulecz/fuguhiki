"""Rule packs as data (DESIGN 9, D-022, D-051). A pack is a system prompt, a JSON answer schema, and a set of
deterministic patterns; it is data, not code, so a reviewer reads it without reading Python. `load(name)` reads the
pack under `fuguhiki/packs/<name>/`; `pack_hash` is a stable fingerprint used in the result cache key (T-012), so a
changed pack never silently reuses an old verdict.
"""
import dataclasses
import hashlib
import json
import pathlib

PACKS_DIR = pathlib.Path(__file__).resolve().parent / "packs"
CATEGORIES = ("TELEMETRY", "DEPS", "RESOLVER", "GATING", "REGISTRY", "OPENNESS", "CODEX", "MALICE", "INJECTION")  # nai's


@dataclasses.dataclass(frozen=True)
class Pack:
    """One rule pack. `rules` is the loaded `rules.json` (categories + structural); `schema` the answer schema."""

    name: str
    system_prompt: str
    schema: dict
    rules: dict


def load(name):
    """Load the pack under `fuguhiki/packs/<name>/`. Raises if a file is missing or a category is absent."""
    directory = PACKS_DIR / name
    if not directory.is_dir():
        raise FileNotFoundError(f"no rule pack {name!r} under {PACKS_DIR}")
    system_prompt = (directory / "system_prompt.md").read_text()
    schema = json.loads((directory / "schema.json").read_text())
    rules = json.loads((directory / "rules.json").read_text())
    try:   # each pack names its own categories in its answer schema (nai's are CATEGORIES; pr's differ, D-137)
        categories = schema["properties"]["findings"]["items"]["properties"]["category"]["enum"]
    except (KeyError, TypeError) as exc:
        raise ValueError(f"pack {name!r}: schema.json has no findings category enum") from exc
    missing = [c for c in categories if c not in rules.get("categories", {})]
    extra = [c for c in rules.get("categories", {}) if c not in categories]
    if missing or extra:
        raise ValueError(f"pack {name!r}: rules.json and schema.json disagree on categories (missing {missing}, "
                         f"extra {extra})")
    return Pack(name=name, system_prompt=system_prompt, schema=schema, rules=rules)


def categories(pack):
    """The categories a finding of this pack may carry, from its answer schema."""
    return tuple(pack.schema["properties"]["findings"]["items"]["properties"]["category"]["enum"])


def pack_hash(pack):
    """A stable sha256 over the pack's content (not its name). Same bytes -> same hash across loads and machines."""
    blob = json.dumps(
        {"system_prompt": pack.system_prompt, "schema": pack.schema, "rules": pack.rules},
        sort_keys=True, ensure_ascii=True, separators=(",", ":"),
    )
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()
