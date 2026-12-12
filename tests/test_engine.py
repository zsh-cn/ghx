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
            mock.patch.object(app_main.logfile, "write", lambda _msg, **_kw: None),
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

    def test_proxy_mode_changes_nothing_and_hints(self) -> None:
        self.engine.mode = "proxy"
        self.engine._take_over()
        self.assertNotIn("apply_hosts", self.calls)
        self.assertNotIn("enable_pac", self.calls)
        self.assertNotIn("save_state", self.calls)
        kinds = []
        while not self.engine.bus.empty():
            kinds.append(self.engine.bus.get_nowait()[1][0])
        self.assertIn("proxy_hint", kinds)


@unittest.skipIf(app_main is None, f"需要带 tkinter 的 Python：{_IMPORT_ERROR}")
class ModeChoiceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = app_main.Engine(queue.Queue())

    def test_auto_prefers_hosts_when_writable(self) -> None:
        with mock.patch.object(syscfg, "can_write_hosts", lambda: True), mock.patch.object(
            app_main.config, "MODE", "auto"
        ):
            self.assertEqual(self.engine._resolve_mode(), "hosts")

    def test_auto_falls_back_to_pac(self) -> None:
        with mock.patch.object(syscfg, "can_write_hosts", lambda: False), mock.patch.object(
            app_main.config, "MODE", "auto"
        ):
            self.assertEqual(self.engine._resolve_mode(), "pac")

    def test_explicit_pac_and_proxy_are_respected(self) -> None:
        with mock.patch.object(syscfg, "can_write_hosts", lambda: True):
            with mock.patch.object(app_main.config, "MODE", "pac"):
                self.assertEqual(self.engine._resolve_mode(), "pac")
            with mock.patch.object(app_main.config, "MODE", "proxy"):
                self.assertEqual(self.engine._resolve_mode(), "proxy")

    def test_hosts_without_permission_degrades_with_notice(self) -> None:
        with mock.patch.object(syscfg, "can_write_hosts", lambda: False), mock.patch.object(
            app_main.config, "MODE", "hosts"
        ):
            self.assertEqual(self.engine._resolve_mode(), "pac")
        kind, payload = self.engine.bus.get_nowait()
        self.assertEqual(kind, "notice")
        self.assertEqual(payload[0], "mode_fallback")


@unittest.skipIf(app_main is None, f"需要带 tkinter 的 Python：{_IMPORT_ERROR}")
class NewModeTest(unittest.TestCase):
    def test_dns_mode_requires_permission(self) -> None:
        engine = app_main.Engine(queue.Queue())
        with mock.patch.object(syscfg, "can_write_hosts", lambda: True), mock.patch.object(
            app_main.config, "MODE", "dns"
        ):
            self.assertEqual(engine._resolve_mode(), "dns")
        with mock.patch.object(syscfg, "can_write_hosts", lambda: False), mock.patch.object(
            app_main.config, "MODE", "dns"
        ):
            self.assertEqual(engine._resolve_mode(), "pac")
        kind, payload = engine.bus.get_nowait()
        self.assertEqual(kind, "notice")
        self.assertEqual(payload[0], "mode_fallback")

    def test_system_mode_needs_no_admin(self) -> None:
        engine = app_main.Engine(queue.Queue())
        with mock.patch.object(syscfg, "can_write_hosts", lambda: False), mock.patch.object(
            app_main.config, "MODE", "system"
        ):
            self.assertEqual(engine._resolve_mode(), "system")

    def test_system_mode_writes_system_proxy_after_snapshot(self) -> None:
        engine = app_main.Engine(queue.Queue())
        engine.mode = "system"
        engine.ports = {"proxy": 38457}
        calls: list[str] = []

        def record(name, result=True):
            def call(*_args, **_kwargs):
                calls.append(name)
                return result

            return call

        with mock.patch.object(app_main.logfile, "write", lambda _msg, **_kw: None), mock.patch.object(
            syscfg, "proxy_snapshot", record("snapshot", {"ProxyEnable": 0})
        ), mock.patch.object(
            syscfg, "enable_system_proxy", record("enable")
        ), mock.patch.object(
            syscfg, "save_state", record("save")
        ), mock.patch.object(
            syscfg, "git_available", lambda: False
        ):
            engine._take_over()
        self.assertIn("enable", calls)
        self.assertLess(calls.index("snapshot"), calls.index("save"))
        self.assertLess(calls.index("save"), calls.index("enable"))

    def test_dns_restore_runs_before_hosts_restore(self) -> None:
        engine = app_main.Engine(queue.Queue())
        engine._dns_snapshot = [{"index": 4, "dhcp": True, "servers": ["192.168.1.1"]}]
        calls: list[str] = []
        with mock.patch.object(app_main.logfile, "write", lambda _msg, **_kw: None), mock.patch.object(
            syscfg, "dns_restore", lambda snap: calls.append("dns")
        ), mock.patch.object(
            syscfg, "restore_hosts", lambda: calls.append("hosts")
        ), mock.patch.object(
            syscfg, "clear_state", lambda: None
        ):
            engine._restore()
        self.assertEqual(calls[:2], ["dns", "hosts"])
        self.assertIsNone(engine._dns_snapshot)


@unittest.skipIf(app_main is None, f"需要带 tkinter 的 Python：{_IMPORT_ERROR}")
class RestoreTest(unittest.TestCase):
    def test_unknown_override_is_not_written_back(self) -> None:
        engine = app_main.Engine(queue.Queue())
        engine._override = None
        with mock.patch.object(syscfg, "restore_hosts"), mock.patch.object(
            syscfg, "proxy_override_set"
        ) as setter, mock.patch.object(syscfg, "clear_state"), mock.patch.object(
            app_main.logfile, "write", lambda _msg, **_kw: None
        ):
            engine._restore()
        setter.assert_not_called()


if __name__ == "__main__":
    unittest.main()
