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


class Missing(unittest.TestCase):
    def test_unknown_pack_raises(self):
        with self.assertRaises(FileNotFoundError):
            packs.load("no-such-pack")


if __name__ == "__main__":
    unittest.main()
