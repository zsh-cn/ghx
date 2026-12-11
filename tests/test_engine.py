from __future__ import annotations

import queue
import unittest
from unittest import mock

import syscfg

try:
    import main as app_main
except ImportError as exc:
    app_main = None
    _IMPORT_ERROR = str(exc)
else:
    _IMPORT_ERROR = ""


@unittest.skipIf(app_main is None, f"需要带 tkinter 的 Python：{_IMPORT_ERROR}")
class TakeOverOrderTest(unittest.TestCase):
    def setUp(self) -> None:
        self.calls: list[str] = []
        self.engine = app_main.Engine(queue.Queue())
        self.engine.ports = {"https": 443, "http": 80, "proxy": 38457}
        self._patches = [
            mock.patch.object(app_main.logfile, "write", lambda _msg: None),
            mock.patch.object(syscfg, "proxy_override_get", lambda: "localhost"),
            mock.patch.object(syscfg, "proxy_override_add", self._record("override_add")),
            mock.patch.object(syscfg, "proxy_override_set", self._record("override_set")),
            mock.patch.object(syscfg, "apply_hosts", self._record("apply_hosts")),
            mock.patch.object(syscfg, "save_state", self._record("save_state")),
            mock.patch.object(syscfg, "git_available", lambda: False),
            mock.patch.object(syscfg, "proxy_snapshot", self._snapshot),
            mock.patch.object(syscfg, "enable_pac", self._record("enable_pac")),
        ]
        for patch in self._patches:
            patch.start()

    def tearDown(self) -> None:
        for patch in self._patches:
            patch.stop()

    def _record(self, name: str):
        def call(*_args, **_kwargs):
            self.calls.append(name)
            return True

        return call

    def _snapshot(self):
        self.calls.append("proxy_snapshot")
        return {"ProxyEnable": 0, "ProxyServer": None, "AutoConfigURL": None}

    def test_state_is_saved_before_hosts_is_touched(self) -> None:
        self.engine.mode = "hosts"
        self.engine._take_over()
        self.assertLess(self.calls.index("save_state"), self.calls.index("apply_hosts"))
        self.assertLess(self.calls.index("save_state"), self.calls.index("override_add"))
        self.assertEqual(self.engine.mode, "hosts")
        self.assertEqual(self.engine._override, "localhost")

    def test_hosts_failure_falls_back_and_restores_override(self) -> None:
        self.engine.mode = "hosts"

        def boom(*_args, **_kwargs):
            raise syscfg.HostsError("没有权限")

        with mock.patch.object(syscfg, "apply_hosts", boom):
            self.engine._take_over()
        self.assertEqual(self.engine.mode, "pac")
        self.assertIn("override_set", self.calls, "hosts 没写成，ProxyOverride 要退回去")
        self.assertIsNone(self.engine._override)
        self.assertIn("enable_pac", self.calls)
        self.assertLess(self.calls.index("proxy_snapshot"), self.calls.index("enable_pac"))
        kind, payload = self.engine.bus.get_nowait()
        self.assertEqual(kind, "notice")
        self.assertEqual(payload[0], "hosts_fallback")

    def test_pac_mode_snapshots_before_writing(self) -> None:
        self.engine.mode = "pac"
        self.engine._take_over()
        self.assertLess(self.calls.index("proxy_snapshot"), self.calls.index("save_state"))
        self.assertLess(self.calls.index("save_state"), self.calls.index("enable_pac"))
        self.assertEqual(self.engine._pac_snapshot["ProxyEnable"], 0)


@unittest.skipIf(app_main is None, f"需要带 tkinter 的 Python：{_IMPORT_ERROR}")
class RestoreTest(unittest.TestCase):
    def test_unknown_override_is_not_written_back(self) -> None:
        engine = app_main.Engine(queue.Queue())
        engine._override = None
        with mock.patch.object(syscfg, "restore_hosts"), mock.patch.object(
            syscfg, "proxy_override_set"
        ) as setter, mock.patch.object(syscfg, "clear_state"), mock.patch.object(
            app_main.logfile, "write", lambda _msg: None
        ):
            engine._restore()
        setter.assert_not_called()


if __name__ == "__main__":
    unittest.main()
