"""Tests for fuguhiki/packs.py: the `nai` pack loads, every category is present, the schema is valid JSON, and the
hash is stable (T-010; DESIGN 9)."""
import json
import re
import unittest

from fuguhiki import packs


class LoadNai(unittest.TestCase):
    def setUp(self):
        self.pack = packs.load("nai")

    def test_system_prompt_nonempty(self):
        self.assertIn("audit", self.pack.system_prompt.lower())

    def test_schema_is_valid_json_object(self):
        self.assertEqual(self.pack.schema["type"], "object")
        verdict = self.pack.schema["properties"]["verdict"]["enum"]
        self.assertEqual(set(verdict), {"CLEAN", "FLAGGED", "INCONCLUSIVE"})

    def test_every_category_present(self):
        for category in packs.CATEGORIES:
            self.assertIn(category, self.pack.rules["categories"], category)

    def test_schema_categories_match_the_pack(self):
        schema_cats = self.pack.schema["properties"]["findings"]["items"]["properties"]["category"]["enum"]
        self.assertEqual(set(schema_cats), set(packs.CATEGORIES))

    def test_patterns_compile(self):
        for name, rule in self.pack.rules["categories"].items():
            for tier in ("blocking", "advisory"):
                for pattern in rule.get(tier, []):
                    re.compile(pattern)  # raises re.error if a pattern is malformed

    def test_every_category_has_both_tier_lists(self):
        for name, rule in self.pack.rules["categories"].items():
            self.assertIn("blocking", rule, name)
            self.assertIn("advisory", rule, name)

    def test_hash_is_stable_across_loads(self):
        self.assertEqual(packs.pack_hash(self.pack), packs.pack_hash(packs.load("nai")))

    def test_hash_changes_with_content(self):
        other = packs.Pack("nai", self.pack.system_prompt + " x", self.pack.schema, self.pack.rules)
        self.assertNotEqual(packs.pack_hash(self.pack), packs.pack_hash(other))


class LostData(unittest.TestCase):
    def read(self, name):
        directory = packs.PACKS_DIR / name
        return (directory / "system_prompt.md").read_text(), json.loads((directory / "schema.json").read_text())

    def test_it_answers_in_the_shape_of_own_without_an_attacker(self):   # D-262: the store and the judge read one shape
        prompt, schema = self.read("lost-data")
        own = self.read("own")[1]
        items, own_items = (s["properties"]["findings"]["items"] for s in (schema, own))
        kinds = items["properties"]["category"].pop("enum")
        own_items["properties"]["category"].pop("enum")
        own_items["properties"].pop("attacker")
        own_items["required"].remove("attacker")
        self.assertEqual(schema, own)
        self.assertEqual(re.findall(r"(?m)^- ([A-Z]+): ", prompt)[:len(kinds)], kinds)
        self.assertTrue(prompt.isascii())
        self.assertIn("an answer given for all items that also reaches something this run made itself", prompt)   # D-264


class Missing(unittest.TestCase):
    def test_unknown_pack_raises(self):
        with self.assertRaises(FileNotFoundError):
            packs.load("no-such-pack")


if __name__ == "__main__":
    unittest.main()
