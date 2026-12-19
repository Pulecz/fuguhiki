"""Rule 32 (llm_vibecoding_standard 2.18.0, T-103): each owner-edited config file has a seeded template in contrib/
whose commented-out settings are the defaults. Each test reads the template as shipped, then with every `# key =`
line turned on, and gets the defaults both times; the profile template also names every key the reader knows."""
import dataclasses
import pathlib
import re
import shutil
import tempfile
import unittest

from fuguhiki import invoke
from fuguhiki.own import profile

CONTRIB = pathlib.Path(__file__).resolve().parents[1] / "contrib"
SETTING = re.compile(r"^# ([a-z_]+) = ")


def turned_on(text):
    """The template with every `# key = value` line uncommented; the `## ` prose stays."""
    return "\n".join(line[2:] if SETTING.match(line) else line for line in text.splitlines()) + "\n"


class Templates(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="fuguhiki-templates-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_profile_template_lists_every_key_and_its_defaults(self):
        text = (CONTRIB / "profile.toml.example").read_text()
        commented = {m.group(1) for line in text.splitlines() if (m := SETTING.match(line))}
        required = set(profile._REQUIRED)
        self.assertEqual(commented | required, set(profile._TYPES))
        self.assertFalse(commented & required)
        defaults = {f.name: (f.default_factory() if f.default_factory is not dataclasses.MISSING else f.default)
                    for f in dataclasses.fields(profile.Profile) if f.name not in required}
        for body in (text, turned_on(text)):
            path = self.tmp / "example.toml"
            path.write_text(body)
            loaded = profile.load(path)
            self.assertEqual({k: getattr(loaded, k) for k in defaults}, defaults)
            self.assertEqual((loaded.name, loaded.exposure), ("example", "local"))

    def test_billing_template_turned_on_is_the_subscription(self):
        text = (CONTRIB / "billing.toml.example").read_text()
        self.assertEqual([m.group(1) for line in text.splitlines() if (m := SETTING.match(line))], ["billing"])
        for body in (text, turned_on(text)):
            path = self.tmp / "billing.toml"
            path.write_text(body)
            self.assertEqual(invoke.billing(path), invoke.Billing())

    def test_templates_are_ascii(self):
        for name in ("profile.toml.example", "billing.toml.example"):
            (CONTRIB / name).read_bytes().decode("ascii")


if __name__ == "__main__":
    unittest.main()
