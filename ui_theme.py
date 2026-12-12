
import contextlib
import ctypes
import sys

PERSONALIZE_KEY = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
NATIVE_THEMES = ("vista", "xpnative")

LIGHT_THEME: dict = {
    "bg": "#f4f5f7",
    "card": "#ffffff",
    "field": "#ffffff",
    "fg": "#111827",
    "muted": "#6b7280",
    "border": "#d7dce4",
    "link": "#2563eb",
    "link_hover": "#1d4ed8",
    "focus": "#2563eb",
    "spinner": "#4b5563",
    "boost": {
        "idle": {"halo": "#eff6ff", "ring": "#dbeafe"},
        "starting": {"halo": "#fffbeb", "ring": "#fde68a"},
        "running": {"halo": "#ecfdf5", "ring": "#a7f3d0"},
        "stopping": {"halo": "#f9fafb", "ring": "#e5e7eb"},
        "error": {"halo": "#fef2f2", "ring": "#fecaca"},
    },
    "notice": {
        "warn": ("#fef3c7", "#92400e", "#f59e0b"),
        "error": ("#fef2f2", "#991b1b", "#f87171"),
        "info": ("#eff6ff", "#1e40af", "#93c5fd"),
    },
}
DARK_THEME: dict = {
    "bg": "#1b1d21",
    "card": "#24272c",
    "field": "#1f2227",
    "fg": "#e6e8eb",
    "muted": "#9aa3ad",
    "border": "#3a3f46",
    "link": "#60a5fa",
    "link_hover": "#93c5fd",
    "focus": "#60a5fa",
    "spinner": "#9aa3ad",
    "boost": {
        "idle": {"halo": "#182338", "ring": "#1d3a5c"},
        "starting": {"halo": "#2a2110", "ring": "#4a3512"},
        "running": {"halo": "#10241c", "ring": "#123b2c"},
        "stopping": {"halo": "#202329", "ring": "#343841"},
        "error": {"halo": "#2a1618", "ring": "#4a1f22"},
    },
    "notice": {
        "warn": ("#2b2113", "#fbbf24", "#a16207"),
        "error": ("#2b1618", "#fca5a5", "#b91c1c"),
        "info": ("#152238", "#93c5fd", "#2563eb"),
    },
}
BOOST_STYLE: dict[str, dict[str, str]] = {
    "idle": {
        "disc": "#2563eb", "sub_fg": "#eff6ff",
        "title": "一键加速", "sub": "点击启动",
    },
    "starting": {
        "disc": "#b45309", "sub_fg": "#ffffff",
        "title": "启动中", "sub": "正在优选 IP",
    },
    "running": {
        "disc": "#047857", "sub_fg": "#d1fae5",
        "title": "停止加速", "sub": "启动成功",
    },
    "stopping": {
        "disc": "#6b7280", "sub_fg": "#ffffff",
        "title": "停止中", "sub": "正在恢复设置",
    },
    "error": {
        "disc": "#dc2626", "sub_fg": "#ffffff",
        "title": "重试", "sub": "启动失败",
    },
}
BOOST_HOVER = {"idle": "#1d4ed8", "running": "#065f46", "error": "#b91c1c"}
TRAY_TIPS = {
    "idle": "未加速",
    "starting": "正在启动",
    "running": "加速中",
    "stopping": "正在停止",
    "error": "启动失败",
}
TRAY_TOGGLE = {
    "idle": ("启动加速", True),
    "starting": ("正在启动…", False),
    "running": ("停止加速", True),
    "stopping": ("正在停止…", False),
    "error": ("重新启动", True),
}
MODE_TEXT = {
    "hosts": "hosts 模式",
    "dns": "DNS 拦截",
    "pac": "PAC 模式",
    "system": "系统代理",
    "proxy": "仅代理模式",
}
LOCKED_STATES = ("starting", "stopping")


def detect_dark() -> bool:
    if sys.platform != "win32":
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, PERSONALIZE_KEY) as key:
            return int(winreg.QueryValueEx(key, "AppsUseLightTheme")[0] or 1) == 0
    except (OSError, ValueError):
        return False


def theme_of(dark: bool) -> dict:
    return DARK_THEME if dark else LIGHT_THEME


def font() -> tuple[str, int]:
    return ("Microsoft YaHei UI", 10) if sys.platform == "win32" else ("Helvetica", 10)


def num_font(size: int, weight: str = "normal") -> tuple[str, int, str]:
    return ("Consolas", size, weight) if sys.platform == "win32" else ("Courier New", size, weight)


def headline(text: str) -> str:
    for line in (text or "").splitlines():
        line = line.strip()
        if line:
            return line
    return "未知错误"


def format_bytes(size: int) -> str:
    value = float(max(0, int(size)))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024
    return f"{value:.0f} B"


def format_duration(seconds: float) -> str:
    total = max(0, int(seconds))
    hours, rest = divmod(total, 3600)
    minutes, secs = divmod(rest, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def enable_dpi_awareness() -> None:
    if sys.platform != "win32":
        return
    try:
        if ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            return
    except Exception:
        pass
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
        return
    except Exception:
        pass
    with contextlib.suppress(Exception):
        ctypes.windll.user32.SetProcessDPIAware()
