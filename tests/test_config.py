"""Unit tests for whitelist configuration (config.py)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from qq_cleaner import config


class ConfigTest(unittest.TestCase):
    def test_write_and_load_roundtrip_with_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cfg_path = config.default_config_path(home)
            config.write_config(
                cfg_path,
                protected_groups=["123456", "789012"],
                default_days=60,
                default_mode="thumb",
                group_names={"123456": "家人群"},
            )
            text = cfg_path.read_text(encoding="utf-8")
            self.assertIn("# 家人群", text)

            loaded = config.load_config(home)
            self.assertTrue(loaded.exists)
            self.assertEqual(loaded.default_days, 60)
            self.assertEqual(loaded.default_mode, "thumb")
            self.assertEqual(loaded.protected_groups, ["123456", "789012"])

    def test_numeric_and_string_group_ids_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "custom.toml"
            p.write_text(
                'default_days = 120\nprotected_groups = [111222, "333444", "111222"]\n',
                encoding="utf-8",
            )
            loaded = config.load_config(Path(tmp), explicit=p)
            self.assertEqual(loaded.default_days, 120)
            self.assertEqual(loaded.protected_groups, ["111222", "333444"])

    def test_invalid_group_id_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bad.toml"
            p.write_text('protected_groups = ["not_a_group"]\n', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "无效"):
                config.load_config(Path(tmp), explicit=p)


if __name__ == "__main__":
    unittest.main()
