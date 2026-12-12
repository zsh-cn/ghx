from __future__ import annotations

import atexit
import os
import shutil
import struct
import sys
import tempfile
import threading
import zlib
from typing import Callable

_IS_WIN = sys.platform == "win32"

if _IS_WIN:
    import ctypes
    from ctypes import wintypes

    HANDLE = ctypes.c_void_p
    UINT = ctypes.c_uint
    DWORD = ctypes.c_ulong
    LRESULT = ctypes.c_ssize_t

    WM_NULL = 0x0000
    WM_DESTROY = 0x0002
    WM_CLOSE = 0x0010
    WM_QUIT = 0x0012
    WM_CONTEXTMENU = 0x007B
    WM_LBUTTONUP = 0x0202
    WM_LBUTTONDBLCLK = 0x0203
    WM_RBUTTONUP = 0x0205

    NIM_ADD = 0
    NIM_MODIFY = 1
    NIM_DELETE = 2

    NIF_MESSAGE = 0x01
    NIF_ICON = 0x02
    NIF_TIP = 0x04
    NIF_INFO = 0x10

    NIIF_INFO = 0x01
    NIIF_NOSOUND = 0x10

    MF_STRING = 0x0000
    MF_SEPARATOR = 0x0800
    MF_GRAYED = 0x0001
    MF_CHECKED = 0x0008
    MF_POPUP = 0x0010

    TPM_RIGHTBUTTON = 0x0002
    TPM_RETURNCMD = 0x0100
    TPM_NONOTIFY = 0x0080

    IMAGE_ICON = 1
    LR_LOADFROMFILE = 0x0010

    WM_SETICON = 0x0080
    ICON_SMALL = 0
    ICON_BIG = 1

    GWL_STYLE = -16
    WS_MAXIMIZEBOX = 0x00010000
    WS_MINIMIZEBOX = 0x00020000
    WS_THICKFRAME = 0x00040000
    WS_SIZEBOX = WS_THICKFRAME

    SWP_NOSIZE = 0x0001
    SWP_NOMOVE = 0x0002
    SWP_NOZORDER = 0x0004
    SWP_NOACTIVATE = 0x0010
    SWP_FRAMECHANGED = 0x0020

    SW_RESTORE = 9
    HWND_TOPMOST = HANDLE(-1)
    HWND_NOTOPMOST = HANDLE(-2)

    SM_CXSMICON = 49
    SM_CYSMICON = 50
    SM_CXICON = 11
    SM_CYICON = 12

    IDI_APPLICATION = 32512

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", DWORD),
            ("Data2", ctypes.c_ushort),
            ("Data3", ctypes.c_ushort),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", DWORD),
            ("hWnd", HANDLE),
            ("uID", UINT),
            ("uFlags", UINT),
            ("uCallbackMessage", UINT),
            ("hIcon", HANDLE),
            ("szTip", ctypes.c_wchar * 128),
            ("dwState", DWORD),
            ("dwStateMask", DWORD),
            ("szInfo", ctypes.c_wchar * 256),
            ("uVersion", UINT),
            ("szInfoTitle", ctypes.c_wchar * 64),
            ("dwInfoFlags", DWORD),
            ("guidItem", GUID),
            ("hBalloonIcon", HANDLE),
        ]

    class WNDCLASSW(ctypes.Structure):
        _fields_ = [
            ("style", UINT),
            ("lpfnWndProc", ctypes.c_void_p),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", HANDLE),
            ("hIcon", HANDLE),
            ("hCursor", HANDLE),
            ("hbrBackground", HANDLE),
            ("lpszMenuName", ctypes.c_wchar_p),
            ("lpszClassName", ctypes.c_wchar_p),
        ]

    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, HANDLE, UINT, UINT, ctypes.c_ssize_t)

    user32.RegisterClassW.argtypes = (ctypes.POINTER(WNDCLASSW),)
    user32.RegisterClassW.restype = ctypes.c_ushort
    user32.CreateWindowExW.argtypes = (
        DWORD, ctypes.c_wchar_p, ctypes.c_wchar_p, DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        HANDLE, HANDLE, HANDLE, HANDLE,
    )
    user32.CreateWindowExW.restype = HANDLE
    user32.DefWindowProcW.argtypes = (HANDLE, UINT, UINT, ctypes.c_ssize_t)
    user32.DefWindowProcW.restype = LRESULT
    user32.DestroyWindow.argtypes = (HANDLE,)
    user32.DestroyWindow.restype = ctypes.c_bool
    user32.RegisterWindowMessageW.argtypes = (ctypes.c_wchar_p,)
    user32.RegisterWindowMessageW.restype = UINT
    user32.GetMessageW.argtypes = (ctypes.POINTER(wintypes.MSG), HANDLE, UINT, UINT)
    user32.GetMessageW.restype = ctypes.c_int
    user32.TranslateMessage.argtypes = (ctypes.POINTER(wintypes.MSG),)
    user32.TranslateMessage.restype = ctypes.c_bool
    user32.DispatchMessageW.argtypes = (ctypes.POINTER(wintypes.MSG),)
    user32.DispatchMessageW.restype = LRESULT
    user32.PostMessageW.argtypes = (HANDLE, UINT, UINT, ctypes.c_ssize_t)
    user32.PostMessageW.restype = ctypes.c_bool
    user32.PostThreadMessageW.argtypes = (DWORD, UINT, UINT, ctypes.c_ssize_t)
    user32.PostThreadMessageW.restype = ctypes.c_bool
    user32.PostQuitMessage.argtypes = (ctypes.c_int,)
    user32.PostQuitMessage.restype = None
    user32.LoadImageW.argtypes = (
        HANDLE, ctypes.c_wchar_p, UINT, ctypes.c_int, ctypes.c_int, UINT,
    )
    user32.LoadImageW.restype = HANDLE
    user32.LoadIconW.argtypes = (HANDLE, HANDLE)
    user32.LoadIconW.restype = HANDLE
    user32.DestroyIcon.argtypes = (HANDLE,)
    user32.DestroyIcon.restype = ctypes.c_bool
    user32.GetSystemMetrics.argtypes = (ctypes.c_int,)
    user32.GetSystemMetrics.restype = ctypes.c_int
    user32.SetWindowPos.argtypes = (
        HANDLE, HANDLE, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, UINT,
    )
    user32.SetWindowPos.restype = ctypes.c_bool
    _get_long = getattr(user32, "GetWindowLongPtrW", None) or user32.GetWindowLongW
    _set_long = getattr(user32, "SetWindowLongPtrW", None) or user32.SetWindowLongW
    _get_long.argtypes = (HANDLE, ctypes.c_int)
    _get_long.restype = ctypes.c_ssize_t
    _set_long.argtypes = (HANDLE, ctypes.c_int, ctypes.c_ssize_t)
    _set_long.restype = ctypes.c_ssize_t
    user32.CreatePopupMenu.restype = HANDLE
    user32.AppendMenuW.argtypes = (HANDLE, UINT, ctypes.c_size_t, ctypes.c_wchar_p)
    user32.AppendMenuW.restype = ctypes.c_bool
    user32.TrackPopupMenu.argtypes = (
        HANDLE, UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, HANDLE, HANDLE,
    )
    user32.TrackPopupMenu.restype = ctypes.c_int
    user32.DestroyMenu.argtypes = (HANDLE,)
    user32.DestroyMenu.restype = ctypes.c_bool
    user32.SetForegroundWindow.argtypes = (HANDLE,)
    user32.SetForegroundWindow.restype = ctypes.c_bool
    user32.GetForegroundWindow.argtypes = ()
    user32.GetForegroundWindow.restype = HANDLE
    user32.GetWindowThreadProcessId.argtypes = (HANDLE, ctypes.POINTER(DWORD))
    user32.GetWindowThreadProcessId.restype = DWORD
    user32.AttachThreadInput.argtypes = (DWORD, DWORD, ctypes.c_bool)
    user32.AttachThreadInput.restype = ctypes.c_bool
    user32.SetActiveWindow.argtypes = (HANDLE,)
    user32.SetActiveWindow.restype = HANDLE
    user32.BringWindowToTop.argtypes = (HANDLE,)
    user32.BringWindowToTop.restype = ctypes.c_bool
    user32.IsIconic.argtypes = (HANDLE,)
    user32.IsIconic.restype = ctypes.c_bool
    user32.ShowWindow.argtypes = (HANDLE, ctypes.c_int)
    user32.ShowWindow.restype = ctypes.c_bool
    user32.GetCursorPos.argtypes = (ctypes.POINTER(wintypes.POINT),)
    user32.GetCursorPos.restype = ctypes.c_bool
    user32.SendMessageW.argtypes = (HANDLE, UINT, UINT, ctypes.c_ssize_t)
    user32.SendMessageW.restype = LRESULT
    shell32.Shell_NotifyIconW.argtypes = (DWORD, ctypes.POINTER(NOTIFYICONDATAW))
    shell32.Shell_NotifyIconW.restype = ctypes.c_bool
    kernel32.GetModuleHandleW.argtypes = (ctypes.c_wchar_p,)
    kernel32.GetModuleHandleW.restype = HANDLE
    kernel32.GetCurrentThreadId.restype = DWORD

    _IDLE_COLOR = (37, 99, 235)
    _RUNNING_COLOR = (5, 150, 105)
    _ERROR_COLOR = (220, 38, 38)
else:
    user32 = shell32 = kernel32 = None
    wintypes = None
    _IDLE_COLOR = _RUNNING_COLOR = _ERROR_COLOR = (0, 0, 0)


_ICON_COLORS = {"idle": _IDLE_COLOR, "running": _RUNNING_COLOR, "error": _ERROR_COLOR}

_BOLT = (
    (0.56, 0.10), (0.27, 0.56), (0.46, 0.56),
    (0.42, 0.90), (0.73, 0.44), (0.53, 0.44),
)
_DISC_RADIUS = 0.472
_SUPERSAMPLE = 4
_ICON_FILES = {
    "idle": ("ghx.ico", (16, 24, 32, 48, 64, 256)),
    "running": ("ghx-running.ico", (16, 24, 32, 48, 64)),
    "error": ("ghx-error.ico", (16, 24, 32, 48, 64)),
}
_FALLBACK_SIZES = (16, 24, 32, 48)
_WINDOW_CLASS = "GhxTrayWindow"
_CALLBACK_MESSAGE = 0x8000 + 0x51
_ICON_ID = 1
_MENU_SHOW = 1
_MENU_TOGGLE = 2
_MENU_QUIT = 3


def _inside_polygon(x: float, y: float, polygon) -> bool:
    inside = False
    count = len(polygon)
    j = count - 1
    for i in range(count):
        xi, yi = polygon[i]
        xj, yj = polygon[j]
        if (yi > y) != (yj > y):
            if x < xi + (y - yi) * (xj - xi) / (yj - yi):
                inside = not inside
        j = i
    return inside


def _render(size: int, color: tuple[int, int, int]) -> list[list[tuple[int, int, int, int]]]:
    samples = _SUPERSAMPLE * _SUPERSAMPLE
    radius2 = _DISC_RADIUS ** 2
    rows: list[list[tuple[int, int, int, int]]] = []
    for py in range(size):
        row: list[tuple[int, int, int, int]] = []
        for px in range(size):
            red = green = blue = 0
            hits = 0
            for sy in range(_SUPERSAMPLE):
                y = (py + (sy + 0.5) / _SUPERSAMPLE) / size
                for sx in range(_SUPERSAMPLE):
                    x = (px + (sx + 0.5) / _SUPERSAMPLE) / size
                    if (x - 0.5) ** 2 + (y - 0.5) ** 2 > radius2:
                        continue
                    if _inside_polygon(x, y, _BOLT):
                        red += 255
                        green += 255
                        blue += 255
                    else:
                        red += color[0]
                        green += color[1]
                        blue += color[2]
                    hits += 1
            if hits == 0:
                row.append((0, 0, 0, 0))
            else:
                row.append(
                    (
                        int(red / hits + 0.5),
                        int(green / hits + 0.5),
                        int(blue / hits + 0.5),
                        int(hits / samples * 255 + 0.5),
                    )
                )
        rows.append(row)
    return rows


def _png_bytes(rows: list[list[tuple[int, int, int, int]]]) -> bytes:
    size = len(rows)
    raw = b"".join(b"\x00" + bytes(v for px in row for v in px) for row in rows)

    def chunk(tag: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def _ico_bytes(color: tuple[int, int, int], sizes=_FALLBACK_SIZES) -> bytes:
    images: list[bytes] = []
    entries: list[tuple[int, int]] = []
    for size in sizes:
        rows = _render(size, color)
        if size >= 256:
            blob = _png_bytes(rows)
        else:
            pixels = bytearray()
            for row in reversed(rows):
                for red, green, blue, alpha in row:
                    pixels += bytes((blue, green, red, alpha))
            mask = bytes(((size + 31) // 32) * 4 * size)
            header = struct.pack(
                "<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0,
                len(pixels) + len(mask), 0, 0, 0, 0,
            )
            blob = header + bytes(pixels) + mask
        entries.append((size, len(blob)))
        images.append(blob)
    offset = 6 + 16 * len(images)
    directory = struct.pack("<HHH", 0, 1, len(images))
    for size, length in entries:
        directory += struct.pack(
            "<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, length, offset
        )
        offset += length
    return directory + b"".join(images)


def _base_dir() -> str:
    bundle = getattr(sys, "_MEIPASS", None)
    if bundle:
        return str(bundle)
    return os.path.dirname(os.path.abspath(__file__))


_fallback_dir = ""


def _fallback_file(name: str) -> str:
    global _fallback_dir
    if not _fallback_dir or not os.path.isdir(_fallback_dir):
        _fallback_dir = tempfile.mkdtemp(prefix="ghx-icon-")
        atexit.register(shutil.rmtree, _fallback_dir, True)
    filename = _ICON_FILES.get(name, _ICON_FILES["idle"])[0]
    path = os.path.join(_fallback_dir, filename)
    if not os.path.exists(path):
        with open(path, "wb") as handle:
            handle.write(_ico_bytes(_ICON_COLORS.get(name, _IDLE_COLOR)))
    return path


def icon_file(name: str = "idle") -> str:
    filename = _ICON_FILES.get(name, _ICON_FILES["idle"])[0]
    path = os.path.join(_base_dir(), filename)
    try:
        if os.path.isfile(path) and os.path.getsize(path) > 0:
            return path
    except OSError:
        pass
    try:
        return _fallback_file(name)
    except Exception:
        return path


def set_window_icon(widget, path: str | None = None) -> None:
    if not _IS_WIN:
        return
    path = path or icon_file("idle")
    if not path or not os.path.isfile(path):
        return
    try:
        hwnd = int(widget.wm_frame(), 16)
    except Exception:
        return
    for kind, metric in ((ICON_BIG, SM_CXICON), (ICON_SMALL, SM_CXSMICON)):
        try:
            size = user32.GetSystemMetrics(metric) or (32 if kind == ICON_BIG else 16)
            handle = user32.LoadImageW(None, path, IMAGE_ICON, size, size, LR_LOADFROMFILE)
            if handle:
                user32.SendMessageW(hwnd, WM_SETICON, kind, handle)
        except Exception:
            pass


def lock_window(widget) -> bool:
    if not _IS_WIN:
        return False
    try:
        hwnd = int(widget.wm_frame(), 16)
    except Exception:
        return False
    if not hwnd:
        return False
    try:
        style = _get_long(hwnd, GWL_STYLE)
        wanted = style & ~(WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_THICKFRAME)
        if wanted != style:
            _set_long(hwnd, GWL_STYLE, wanted)
        user32.SetWindowPos(
            hwnd, None, 0, 0, 0, 0,
            SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        )
        return True
    except Exception:
        return False


def raise_window(widget) -> bool:
    """把窗口带到前台并激活，即使它只是缩在任务栏里、不在最前。

    Windows 只允许“最近收到用户输入的线程”设置前台窗口，托盘点击
    发生在托盘线程、主窗口却属于主线程，直接 SetForegroundWindow 会被
    系统静默拒绝。这里先把当前线程挂到前台窗口所属线程上借来权限，
    抬升完成后再解除挂接。
    """
    if not _IS_WIN:
        return False
    try:
        hwnd = int(widget.wm_frame(), 16)
    except Exception:
        return False
    if not hwnd:
        return False
    try:
        target = HANDLE(hwnd)
        current = kernel32.GetCurrentThreadId()
        own_thread = user32.GetWindowThreadProcessId(target, None)
        foreground = user32.GetForegroundWindow()
        fg_thread = user32.GetWindowThreadProcessId(foreground, None) if foreground else 0
        attached = False
        if fg_thread and fg_thread not in (current, own_thread):
            attached = bool(user32.AttachThreadInput(current, fg_thread, True))
        try:
            if user32.IsIconic(target):
                user32.ShowWindow(target, SW_RESTORE)
            user32.BringWindowToTop(target)
            user32.SetForegroundWindow(target)
            user32.SetActiveWindow(target)
        finally:
            if attached:
                user32.AttachThreadInput(current, fg_thread, False)
        user32.SetWindowPos(
            target, HWND_TOPMOST, 0, 0, 0, 0,
            SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE,
        )
        user32.SetWindowPos(
            target, HWND_NOTOPMOST, 0, 0, 0, 0,
            SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE,
        )
        return True
    except Exception:
        return False


class Tray:

    def __init__(
        self,
        post: Callable[[Callable[[], None]], None],
        on_show: Callable[[], None],
        on_toggle: Callable[[], None],
        on_quit: Callable[[], None],
    ) -> None:
        self._post = post
        self._on_show = on_show
        self._on_toggle = on_toggle
        self._on_quit = on_quit
        self.available = False
        self.icon_path = ""
        self._hwnd = 0
        self._thread_id = 0
        self._added = False
        self._icons: dict[str, object] = {}
        self._wndproc_ref = None
        self._taskbar_message = 0
        self._tooltip = "GHX"
        self._toggle_label = "启动加速"
        self._toggle_enabled = True
        self._current_icon = "idle"
        self._lock = threading.Lock()
        self._ready = threading.Event()
        self._thread: threading.Thread | None = None
        if not _IS_WIN:
            return
        self._thread = threading.Thread(target=self._run, name="ghx-tray", daemon=True)
        self._thread.start()
        self._ready.wait(3.0)


    def _run(self) -> None:
        try:
            self._thread_id = kernel32.GetCurrentThreadId()
            self._create()
        except Exception:
            self.available = False
        finally:
            self._ready.set()
        if not self.available:
            self._teardown()
            return
        message = wintypes.MSG()
        while True:
            result = user32.GetMessageW(ctypes.byref(message), None, 0, 0)
            if result <= 0:
                break
            user32.TranslateMessage(ctypes.byref(message))
            user32.DispatchMessageW(ctypes.byref(message))
        self._teardown()

    def _create(self) -> None:
        instance = kernel32.GetModuleHandleW(None)
        self._wndproc_ref = WNDPROC(self._wndproc)
        wc = WNDCLASSW()
        wc.lpfnWndProc = ctypes.cast(self._wndproc_ref, ctypes.c_void_p)
        wc.hInstance = instance
        wc.lpszClassName = _WINDOW_CLASS
        user32.RegisterClassW(ctypes.byref(wc))
        self._hwnd = user32.CreateWindowExW(
            0, _WINDOW_CLASS, "GHX", 0, 0, 0, 0, 0, None, None, instance, None
        )
        if not self._hwnd:
            raise OSError("无法创建托盘窗口")
        self._taskbar_message = user32.RegisterWindowMessageW("TaskbarCreated")
        for name in _ICON_COLORS:
            self._icons[name] = self._load_icon(name)
        self.icon_path = icon_file("idle")
        self._apply(add=True)
        self.available = bool(self._added)

    def _load_icon(self, name: str):
        handle = None
        try:
            path = icon_file(name)
            cx = user32.GetSystemMetrics(SM_CXSMICON) or 16
            cy = user32.GetSystemMetrics(SM_CYSMICON) or 16
            handle = user32.LoadImageW(None, path, IMAGE_ICON, cx, cy, LR_LOADFROMFILE)
        except Exception:
            handle = None
        if not handle:
            handle = user32.LoadIconW(None, ctypes.c_void_p(IDI_APPLICATION))
        return handle


    def _apply(self, add: bool = False) -> None:
        if not self._hwnd:
            return
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = self._hwnd
        nid.uID = _ICON_ID
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        nid.uCallbackMessage = _CALLBACK_MESSAGE
        nid.hIcon = self._icons.get(self._current_icon) or self._icons.get("idle")
        nid.szTip = self._tooltip[:127]
        action = NIM_ADD if add or not self._added else NIM_MODIFY
        self._added = bool(shell32.Shell_NotifyIconW(action, ctypes.byref(nid)))

    def update(
        self,
        tooltip: str | None = None,
        toggle_label: str | None = None,
        toggle_enabled: bool | None = None,
        icon: str | None = None,
    ) -> None:
        if not self.available:
            return
        with self._lock:
            if tooltip is not None:
                self._tooltip = tooltip
            if toggle_label is not None:
                self._toggle_label = toggle_label
            if toggle_enabled is not None:
                self._toggle_enabled = toggle_enabled
            if icon is not None:
                self._current_icon = icon if icon in _ICON_COLORS else "idle"
            self._apply()

    def notify(self, title: str, text: str) -> None:
        if not self.available or not self._hwnd:
            return
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = self._hwnd
        nid.uID = _ICON_ID
        nid.uFlags = NIF_INFO
        nid.szInfoTitle = title[:63]
        nid.szInfo = text[:255]
        nid.dwInfoFlags = NIIF_INFO | NIIF_NOSOUND
        shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))

    def _popup(self) -> None:
        menu = user32.CreatePopupMenu()
        if not menu:
            return
        choice = 0
        try:
            user32.AppendMenuW(menu, MF_STRING, _MENU_SHOW, "显示主界面")
            flags = MF_STRING if self._toggle_enabled else (MF_STRING | MF_GRAYED)
            user32.AppendMenuW(menu, flags, _MENU_TOGGLE, self._toggle_label)
            user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
            user32.AppendMenuW(menu, MF_STRING, _MENU_QUIT, "退出")
            point = wintypes.POINT()
            user32.GetCursorPos(ctypes.byref(point))
            user32.SetForegroundWindow(self._hwnd)
            choice = user32.TrackPopupMenu(
                menu,
                TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                point.x, point.y, 0, self._hwnd, None,
            )
            user32.PostMessageW(self._hwnd, WM_NULL, 0, 0)
        finally:
            user32.DestroyMenu(menu)
        if choice == _MENU_SHOW:
            self._post(self._on_show)
        elif choice == _MENU_TOGGLE and self._toggle_enabled:
            self._post(self._on_toggle)
        elif choice == _MENU_QUIT:
            self._post(self._on_quit)

    def _wndproc(self, hwnd, message, wparam, lparam):
        try:
            if message == _CALLBACK_MESSAGE:
                event = lparam & 0xFFFF
                if event in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                    self._post(self._on_show)
                elif event in (WM_RBUTTONUP, WM_CONTEXTMENU):
                    self._popup()
                return 0
            if self._taskbar_message and message == self._taskbar_message:
                self._added = False
                self._apply(add=True)
                return 0
            if message == WM_CLOSE:
                user32.DestroyWindow(hwnd)
                return 0
            if message == WM_DESTROY:
                user32.PostQuitMessage(0)
                return 0
        except Exception:
            return 0
        return user32.DefWindowProcW(hwnd, message, wparam, lparam)


    def close(self) -> None:
        if not _IS_WIN:
            return
        if self.available:
            self.available = False
            with self._lock:
                if self._hwnd:
                    nid = NOTIFYICONDATAW()
                    nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
                    nid.hWnd = self._hwnd
                    nid.uID = _ICON_ID
                    shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
        hwnd = self._hwnd
        if hwnd:
            user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        if thread is not None and thread.is_alive() and self._thread_id:
            user32.PostThreadMessageW(self._thread_id, WM_QUIT, 0, 0)
            thread.join(timeout=1.0)

    def _teardown(self) -> None:
        for handle in self._icons.values():
            if handle:
                try:
                    user32.DestroyIcon(handle)
                except Exception:
                    pass
        self._icons.clear()
        hwnd, self._hwnd = self._hwnd, 0
        if hwnd:
            try:
                user32.DestroyWindow(hwnd)
            except Exception:
                pass
        self._wndproc_ref = None


def write_icons(directory: str | None = None) -> list[str]:
    target = directory or os.path.dirname(os.path.abspath(__file__))
    written = []
    for name, (filename, sizes) in _ICON_FILES.items():
        path = os.path.join(target, filename)
        with open(path, "wb") as handle:
            handle.write(_ico_bytes(_ICON_COLORS[name], sizes))
        written.append(path)
    return written


if __name__ == "__main__":
    for item in write_icons():
        print(f"{item}  {os.path.getsize(item)} bytes")
