from __future__ import annotations

import tempfile
import threading
import time
import tkinter as tk
import unittest
from pathlib import Path
from unittest import mock

from gda.downloader import DownloadTask
from gda.gui import GdaWindow
from gda.manager import DownloadManager
from gda.settings import GdaSettings


class GdaTaskSelectionTests(unittest.TestCase):
    def setUp(self):
        try:
            self.manager = DownloadManager(GdaSettings())
            self.ui = GdaWindow(None, self.manager, host_app=None, standalone=True)
        except tk.TclError as exc:
            self.skipTest(f"当前环境无法创建图形窗口：{exc}")
        self.win = self.ui.win
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.ui.shutdown()
        self.win.destroy()
        self.tmp.cleanup()

    def _add_task(self, name: str, url: str):
        task = self.manager.add_file_task(
            url, dest_dir=self.tmp.name, filename=name, start_now=False
        )
        return task

    def test_selection_survives_live_tree_refresh(self):
        t1 = self._add_task("a.zip", "https://github.com/a/r1/archive/refs/heads/main.zip")
        t2 = self._add_task("b.zip", "https://github.com/a/r2/archive/refs/heads/main.zip")
        self.win.update()
        self.ui._refresh_task_tree(force=True)
        iid2 = f"t{t2.id}"
        self.ui.task_tree.selection_set(iid2)
        self.ui.task_tree.focus(iid2)
        self.win.update()

        for i in range(10):
            t2.stats.state = "running"
            t2.stats.speed = 1024 * (i + 1)
            t2.stats.done = 4096 * (i + 1)
            self.ui._refresh_task_tree()
            self.win.update()
            self.assertEqual(self.ui.task_tree.selection(), (iid2,))
            self.assertIs(self.ui._find_selected_task(), t2)
            self.assertEqual(self.ui._selected_task_id, t2.id)
            self.assertIsNot(self.ui._find_selected_task(), t1)

    def test_selected_id_fallback_when_tree_selection_cleared(self):
        task = self._add_task("c.zip", "https://github.com/a/r3/archive/refs/heads/main.zip")
        self.ui._refresh_task_tree(force=True)
        self.ui.task_tree.selection_set(f"t{task.id}")
        self.win.update()
        self.ui._on_task_select()
        self.assertEqual(self.ui._selected_task_id, task.id)

        self.ui.task_tree.selection_remove(f"t{task.id}")
        self.ui._refresh_task_tree()
        self.assertIs(self.ui._find_selected_task(), task)
        self.assertEqual(self.ui.task_tree.selection(), (f"t{task.id}",))

    def test_buttons_dispatch_to_selected_task(self):
        task = self._add_task("d.zip", "https://github.com/a/r4/archive/refs/heads/main.zip")
        self.ui._refresh_task_tree(force=True)
        self.ui.task_tree.selection_set(f"t{task.id}")
        self.win.update()

        with mock.patch.object(task, "pause") as m_pause:
            self.ui._task_pause()
            m_pause.assert_called_once_with()

        with mock.patch.object(task, "resume") as m_resume:
            self.ui._task_resume()
            m_resume.assert_called_once_with()

        with mock.patch("gda.gui.messagebox.askokcancel", return_value=True) as m_ask:
            with mock.patch.object(task, "cancel") as m_cancel:
                self.ui._task_cancel()
                m_ask.assert_called_once()
                m_cancel.assert_called_once_with()

        with mock.patch("gda.gui.messagebox.askokcancel", return_value=False):
            with mock.patch.object(task, "cancel") as m_cancel_no:
                self.ui._task_cancel()
                m_cancel_no.assert_not_called()

        with mock.patch.object(task, "retry") as m_retry:
            self.ui._task_retry()
            m_retry.assert_called_once_with()

    def test_clicking_task_never_opens_folder(self):
        task = self._add_task("e.zip", "https://github.com/a/r5/archive/refs/heads/main.zip")
        self.ui._refresh_task_tree(force=True)
        self.win.update()
        tree = self.ui.task_tree
        iid = f"t{task.id}"
        self.assertEqual(tree.bind("<Double-1>"), "")

        box = tree.bbox(iid, "name")
        if not box:
            self.win.geometry("960x700")
            self.win.update()
            box = tree.bbox(iid, "name")
        self.assertTrue(box)
        x = box[0] + min(20, box[2] - 1)
        y = box[1] + box[3] // 2

        with mock.patch.object(self.ui, "_open_path") as m_open:
            for _ in range(4):
                tree.event_generate("<Button-1>", x=x, y=y)
                tree.event_generate("<ButtonRelease-1>", x=x, y=y)
                self.win.update()
            m_open.assert_not_called()
        self.assertIn(iid, tree.selection())


class GdaRetryTests(unittest.TestCase):
    def test_retry_waits_for_old_thread_then_starts(self):
        with tempfile.TemporaryDirectory() as tmp:
            task = DownloadTask(
                "https://github.com/a/b/archive/refs/heads/main.zip",
                Path(tmp),
                filename="b.zip",
                settings=GdaSettings(),
            )
            release = threading.Event()

            def slow_worker():
                release.wait(timeout=3.0)

            old = threading.Thread(target=slow_worker, daemon=True)
            old.start()
            task._thread = old
            task.stats.state = "running"
            task.cancel()
            self.assertEqual(task.stats.state, "cancelled")

            with mock.patch.object(task, "start") as m_start:
                task.retry()
                self.assertEqual(task.stats.state, "pending")
                time.sleep(0.2)
                m_start.assert_not_called()
                release.set()
                old.join(timeout=2.0)
                for _ in range(50):
                    if m_start.called:
                        break
                    time.sleep(0.05)
                m_start.assert_called_once_with()

    def test_cancel_during_pending_retry_aborts_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            task = DownloadTask(
                "https://github.com/a/b/archive/refs/heads/main.zip",
                Path(tmp),
                filename="b.zip",
                settings=GdaSettings(),
            )
            release = threading.Event()

            def slow_worker():
                release.wait(timeout=3.0)

            old = threading.Thread(target=slow_worker, daemon=True)
            old.start()
            task._thread = old
            task.stats.state = "running"
            task.cancel()
            with mock.patch.object(task, "start") as m_start:
                task.retry()
                task.cancel()
                release.set()
                old.join(timeout=2.0)
                time.sleep(0.3)
                m_start.assert_not_called()


if __name__ == "__main__":
    unittest.main()
