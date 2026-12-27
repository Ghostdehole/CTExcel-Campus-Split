"""The offline report must stay faithful to the downloaded template."""
from base64 import b64encode
from hashlib import sha256
import json
import re
from unittest import TestCase
from unittest.mock import patch

from tools.catalog_page import directory, inventory


class DirectoryTests(TestCase):
    def setUp(self):
        self.body = b"rule-providers:\n" + b"".join(
            f"  {k}:\n    type: inline\n    behavior: domain\n    payload:\n      - 'x.test'\n".encode()
            for k in ["default", "extra", "reused", "guard"])
        self.availability = {"active": 1, "optional": 1, "equivalents": {"reused": "extra"}, "guards": ["guard"]}
        self.select = {"options": [{"id": "choice", "parts": ["extra"], "current": "off",
                                    "title": "</script><img src=x>", "via": ["campus"]}],
                       "plan": [{"provider": "default", "route": "校园网"}], "aliases": [], "exclusive": []}
        self.meta = {"selection": self.select, "release": "test",
                     "counts": {"providers": 4, "matchers": 4, "active_providers": 1, "active_matchers": 1}}

    def test_script_is_pinned_and_labels_are_data(self):
        with patch("tools.catalog_page._preset", return_value={"choice": "campus"}):
            text = directory(self.meta, self.availability, {}, self.body).decode()
        self.assertNotIn("<img", text)
        self.assertNotIn("fetch(", text)
        self.assertEqual(text.count("</script>"), 2)
        source, = re.findall(r"<script>(.*?)</script>", text, re.S)
        self.assertIn("script-src 'sha256-"+b64encode(sha256(source.encode()).digest()).decode()+"'", text)
        data = json.loads(re.search(r'type="application/json">(.*?)</script>', text).group(1))
        self.assertEqual([r[6] for r in data["rows"]], ["on", "off", "alias", "guard"])
        self.assertEqual(data["rows"][1][1], "</script><img src=x>")
        self.assertEqual(data["rows"][0][5], "校园网")

    def test_inventory_or_preset_mismatch_fails(self):
        for wrong in ({"wrong": "campus"}, {"choice": "reject"}):
            with self.assertRaisesRegex(ValueError, "metered"):
                inventory(self.meta, self.availability, {}, self.body, wrong)
        with self.assertRaisesRegex(ValueError, "inventory"):
            inventory(self.meta, self.availability, {}, self.body.replace(b"  guard:", b"  missing:"), {})
        with self.assertRaisesRegex(ValueError, "count"):
            inventory(self.meta, self.availability, {}, self.body + b"      - 'z.test'\n", {})
        self.select["options"][0]["current"] = "hotspot"
        with self.assertRaisesRegex(ValueError, "default"):
            inventory(self.meta, self.availability, {}, self.body, {})

    def test_both_validity_boundaries_reach_the_offline_directory(self):
        start, end = "2031-01-01T00:00:00Z", "2031-01-02T00:00:00Z"
        self.select["options"][0].update(source_utc=start, expires=end)
        data = inventory(self.meta, self.availability, {}, self.body, {})
        for row in data["rows"][1:3]:
            self.assertEqual((row[-1], row[10]), (start, end))
