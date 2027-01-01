from __future__ import annotations

import contextlib
import ctypes
import sys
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

    def test_window_titles_and_child_dialog_icon(self):
        app = self._new_app()
        dlg = None
        try:
            def label_texts(widget):
                texts = []
                for child in widget.winfo_children():
                    if child.winfo_class() in ("Label", "TLabel"):
                        with contextlib.suppress(tk.TclError):
                            texts.append(str(child.cget("text")))
                    texts.extend(label_texts(child))
                return texts

            texts = label_texts(app)
            self.assertIn("GitHub 加速工具", texts)
            self.assertNotIn("GitHub 加速器", texts)

            dlg = app._dialog("测试窗口", 320, 200)
            dlg.update_idletasks()
            if sys.platform == "win32":
                hwnd = int(dlg.wm_frame(), 16)
                user32 = ctypes.windll.user32
                icon_handles = [
                    user32.SendMessageW(hwnd, 0x007F, kind, 0) for kind in (1, 0, 2)
                ]
                self.assertTrue(any(icon_handles))
            dlg.destroy()
            dlg = None

            gda_win = open_download_accelerator(app)
            self.assertEqual(gda_win.win.title(), "GDA")
            self.assertEqual(gda_win._title_label.cget("text"), "GitHub 下载加速工具")
            gda_win._open_settings()
            settings_dialogs = [
                child
                for child in gda_win.win.winfo_children()
                if isinstance(child, tk.Toplevel) and child.title() == "设置"
            ]
            self.assertEqual(len(settings_dialogs), 1)
            settings_dialogs[0].destroy()
        finally:
            if dlg is not None and dlg.winfo_exists():
                dlg.destroy()
            app._shutdown_app()

if __name__ == "__main__":
    unittest.main()
