from __future__ import annotations

import contextlib
import tkinter as tk
import unittest

import main as ghx_main
from gda.gui import open_download_accelerator

class GdaEmbedMenuTests(unittest.TestCase):
    def _new_app(self):
        try:
            return ghx_main.GhxApp()
        except tk.TclError as exc:
            self.skipTest(f"当前环境无法创建图形窗口：{exc}")

    def test_tools_menu_and_singleton_window(self):
        app = self._new_app()
        try:
            menu_texts = []
            for i in range(app._menubar.index("end") + 1):
                with contextlib.suppress(tk.TclError):
                    menu_texts.append(app._menubar.entrycget(i, "label"))
            self.assertIn("工具", menu_texts)
            tools_menu = app._tools_menu
            labels = []
            for idx in range(tools_menu.index("end") + 1):
                with contextlib.suppress(tk.TclError):
                    labels.append(tools_menu.entrycget(idx, "label"))
            self.assertIn("下载加速…", labels)

            tools_menu.invoke(0)
            app.update_idletasks()
            win1 = app._gda_window
            self.assertIsNotNone(win1)
            self.assertTrue(win1.win.winfo_exists())

            app._open_download_accelerator()
            win2 = app._gda_window
            self.assertIs(win1, win2)

            win1._on_close()
            self.assertEqual(win1.win.wm_state(), "withdrawn")
            win1.show()
            self.assertNotEqual(win1.win.wm_state(), "withdrawn")
        finally:
            app._shutdown_app()

    def test_open_download_accelerator_function(self):
        app = self._new_app()
        try:
            w = open_download_accelerator(app)
            self.assertIs(w, app._gda_window)
            self.assertTrue(w.embedded)
        finally:
            app._shutdown_app()

if __name__ == "__main__":
    unittest.main()
