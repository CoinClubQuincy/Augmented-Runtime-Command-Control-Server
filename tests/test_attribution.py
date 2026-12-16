"""The CPAL-1.0 Exhibit B attribution must stay identical everywhere it is stated."""
import re
import unittest
from pathlib import Path

from arc_cli import attribution

ROOT = Path(__file__).resolve().parents[1]


class AttributionTests(unittest.TestCase):
    def test_license_exhibit_b_matches_module(self):
        text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("Common Public Attribution License Version 1.0 (CPAL)"))
        self.assertIn(f"Attribution Copyright Notice: {attribution.COPYRIGHT}\n", text)
        self.assertIn(f"Attribution Phrase (not exceeding 10 words): {attribution.PHRASE}\n", text)
        self.assertIn(f"Attribution URL: {attribution.URL}\n", text)
        self.assertIn("Display of Attribution Information is required in Larger Works", text)

    def test_phrase_within_license_limit(self):
        words = [w for w in re.split(r"\s+", attribution.PHRASE) if re.search(r"\w", w)]
        self.assertLessEqual(len(words), 10)

    def test_notice_and_package_metadata(self):
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        for value in (attribution.PHRASE, attribution.COPYRIGHT, attribution.URL, "CPAL-1.0"):
            self.assertIn(value, notice)
        self.assertIn('license = {text = "CPAL-1.0"}', (ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    def test_desktop_shows_attribution_at_launch(self):
        for name in ("portfolio_desktop.py", "arc_desktop.py"):
            source = (ROOT / "arc_cli" / name).read_text(encoding="utf-8")
            self.assertRegex(source, r"from \. import (attribution|.*\battribution\b)", name)
            self.assertIn("text=attribution.PHRASE", source, name)
            self.assertIn("attribution.URL", source, name)


if __name__ == "__main__":
    unittest.main()
