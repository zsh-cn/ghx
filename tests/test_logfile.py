from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

import config
import logfile


class LogFormatTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "ghx.log"
        self._original_path = logfile.LOG_PATH
        self._original_level = config.LOG_LEVEL
        self._original_max = config.LOG_MAX_BYTES
        logfile.LOG_PATH = self.path
        config.LOG_LEVEL = "Info"
        config.LOG_MAX_BYTES = 1024 * 1024

    def tearDown(self) -> None:
        logfile.LOG_PATH = self._original_path
        config.LOG_LEVEL = self._original_level
        config.LOG_MAX_BYTES = self._original_max
        self._tmp.cleanup()

    def _lines(self) -> list[str]:
        return self.path.read_text(encoding="utf-8").splitlines()

    def test_steam_style_layout(self) -> None:
        logfile.write("hello", level="Info", category="Test")
        lines = self._lines()
        self.assertEqual(len(lines), 1)
        stamp, level, category, message, detail = lines[0].split("|", 4)
        self.assertRegex(stamp, r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}$")
        self.assertEqual(level, "Info")
        self.assertEqual(category, "Test")
        self.assertEqual(message, "hello")
        self.assertEqual(detail.strip(), "")

    def test_default_category_and_level(self) -> None:
        logfile.write("plain")
        line = self._lines()[0]
        self.assertIn("|Info|GHX|plain|", line)

    def test_level_filter(self) -> None:
        config.LOG_LEVEL = "Warn"
        logfile.debug("hidden")
        logfile.info("hidden")
        logfile.warn("shown")
        lines = self._lines()
        self.assertEqual(len(lines), 1)
        self.assertIn("|Warn|GHX|shown|", lines[0])

    def test_exception_is_appended(self) -> None:
        try:
            raise ValueError("boom")
        except ValueError as exc:
            logfile.error("failed", exc=exc)
        text = self.path.read_text(encoding="utf-8")
        self.assertIn("|Error|GHX|failed| ", text)
        self.assertIn("ValueError: boom", text)
        self.assertIn("Traceback", text)

    def test_multiline_message_is_indented(self) -> None:
        logfile.info("first\nsecond")
        text = self.path.read_text(encoding="utf-8")
        self.assertIn("first\n    second", text)

    def test_rotation_keeps_three_backups(self) -> None:
        config.LOG_MAX_BYTES = 120
        for tag in "abcd":
            logfile.info(tag * 200)
        backup1 = self.path.with_name(self.path.name + ".1")
        backup2 = self.path.with_name(self.path.name + ".2")
        backup3 = self.path.with_name(self.path.name + ".3")
        self.assertTrue(backup1.exists())
        self.assertTrue(backup2.exists())
        self.assertTrue(backup3.exists())
        self.assertIn("d", self.path.read_text(encoding="utf-8"))
        self.assertIn("a", backup3.read_text(encoding="utf-8"))

    def test_level_enabled(self) -> None:
        config.LOG_LEVEL = "Warn"
        self.assertFalse(logfile.level_enabled("Debug"))
        self.assertTrue(logfile.level_enabled("Warn"))
        self.assertTrue(logfile.level_enabled("Error"))


class RegexSmokeTest(unittest.TestCase):
    def test_timestamp_shape(self) -> None:
        stamp = logfile._stamp()
        self.assertRegex(stamp, re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}$"))


if __name__ == "__main__":
    unittest.main()
