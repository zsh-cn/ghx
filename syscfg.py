from __future__ import annotations
import contextlib
import ctypes
import json
import os
import subprocess
import sys
import time
from pathlib import Path
import config
HOSTS_PATH = Path(os.path.expandvars(r"%SystemRoot%\System32\drivers\etc\hosts"))
BEGIN_MARK = "# ghx begin"
END_MARK = "# ghx end"
CONFLICT_MARK = "# ghx: "
CRLF = "\r\n"
REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
VALUE_ENABLE = "ProxyEnable"
VALUE_SERVER = "ProxyServer"
VALUE_OVERRIDE = "ProxyOverride"
VALUE_AUTOCONFIG = "AutoConfigURL"
STATE_FILE = config.HOME_DIR / "state.json"
_INTERNET_OPTION_REFRESH = 37
_INTERNET_OPTION_SETTINGS_CHANGED = 39


class HostsError(RuntimeError):
    pass


def supported() -> bool:
    return sys.platform == "win32"


def _read_hosts() -> tuple[str, str]:
    raw = HOSTS_PATH.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", "replace"), "utf-8"
    for encoding in ("utf-8", "gbk", "latin-1"):
        try:
            return raw.decode(encoding), encoding
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1"), "latin-1"


def _write_hosts(text: str, encoding: str) -> None:
    try:
        HOSTS_PATH.write_text(text, encoding=encoding, newline="")
    except PermissionError as exc:
        raise HostsError("没有写入 hosts 的权限，请以管理员身份运行") from exc
    except OSError as exc:
        raise HostsError(f"写入 hosts 失败：{exc}") from exc


def _newline_of(text: str) -> str:
    return CRLF if CRLF in text else "\n"


def can_write_hosts() -> bool:
    if not supported() or not HOSTS_PATH.is_file():
        return False
    try:
        with open(HOSTS_PATH, "a", encoding="utf-8"):
            return True
    except OSError:
        return False


def _strip_block(lines: list[str]) -> tuple[list[str], bool]:
    out: list[str] = []
    inside = False
    found = False
    for line in lines:
        if line.strip() == BEGIN_MARK:
            inside = True
            found = True
            continue
        if line.strip() == END_MARK:
            inside = False
            continue
        if not inside:
            out.append(line)
    return out, found


def _is_conflicting(line: str, domain_set: config.DomainSet) -> bool:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return False
    items = stripped.replace("\t", " ").split(" ")
    items = [item for item in items if item]
    if len(items) < 2:
        return False
    return domain_set.match(items[1].strip("."))


def apply_hosts(domains: tuple[str, ...], domain_set: config.DomainSet) -> bool:
    if not supported():
        return False
    text, encoding = _read_hosts()
    newline = _newline_of(text)
    lines = text.splitlines()
    lines, _ = _strip_block(lines)
    for index, line in enumerate(lines):
        if _is_conflicting(line, domain_set):
            lines[index] = CONFLICT_MARK + line
    block = [BEGIN_MARK]
    block += [f"127.0.0.1 {domain}" for domain in domains]
    block.append(END_MARK)
    while lines and not lines[-1].strip():
        lines.pop()
    lines.append("")
    lines.extend(block)
    lines.append("")
    _write_hosts(newline.join(lines), encoding)
    flush_dns()
    return True


def restore_hosts() -> bool:
    if not supported() or not HOSTS_PATH.is_file():
        return False
    try:
        text, encoding = _read_hosts()
    except OSError:
        return False
    newline = _newline_of(text)
    lines, found = _strip_block(text.splitlines())
    restored = False
    for index, line in enumerate(lines):
        if line.startswith(CONFLICT_MARK):
            lines[index] = line[len(CONFLICT_MARK):]
            restored = True
    if not found and not restored:
        return False
    while lines and not lines[-1].strip():
        lines.pop()
    text = newline.join(lines) + newline
    try:
        _write_hosts(text, encoding)
    except HostsError:
        return False
    flush_dns()
    return True


def flush_dns() -> None:
    if not supported():
        return
    try:
        ctypes.windll.dnsapi.DnsFlushResolverCache()
    except Exception:
        pass
    try:
        subprocess.run(
            ["ipconfig", "/flushdns"],
            capture_output=True,
            timeout=15,
            creationflags=0x08000000,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def notify_change() -> None:
    if not supported():
        return
    with contextlib.suppress(Exception):
        wininet = ctypes.windll.Wininet
        wininet.InternetSetOptionW(0, _INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
        wininet.InternetSetOptionW(0, _INTERNET_OPTION_REFRESH, 0, 0)


def _read_proxy_values() -> dict[str, object] | None:
    if not supported():
        return None
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_PATH) as key:
            snapshot: dict[str, object] = {}
            for name in (VALUE_ENABLE, VALUE_SERVER, VALUE_AUTOCONFIG, VALUE_OVERRIDE):
                try:
                    snapshot[name] = winreg.QueryValueEx(key, name)[0]
                except FileNotFoundError:
                    snapshot[name] = None
            return snapshot
    except OSError:
        return None


def proxy_snapshot() -> dict | None:
    return _read_proxy_values()


def proxy_override_get() -> str | None:
    if not supported():
        return None
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_PATH) as key:
            try:
                return str(winreg.QueryValueEx(key, VALUE_OVERRIDE)[0] or "")
            except FileNotFoundError:
                return ""
    except OSError:
        return None


def proxy_override_add(patterns: list[str]) -> bool:
    if not supported():
        return False
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE
        ) as key:
            try:
                previous = str(winreg.QueryValueEx(key, VALUE_OVERRIDE)[0] or "")
            except FileNotFoundError:
                previous = ""
            items = [item.strip() for item in previous.split(";") if item.strip()]
            seen = set(items)
            for pattern in patterns:
                if pattern not in seen:
                    items.append(pattern)
                    seen.add(pattern)
            winreg.SetValueEx(key, VALUE_OVERRIDE, 0, winreg.REG_SZ, ";".join(items))
        notify_change()
        return True
    except OSError:
        return False


def proxy_override_set(value: str) -> None:
    if not supported():
        return
    with contextlib.suppress(OSError):
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_SET_VALUE
        ) as key:
            winreg.SetValueEx(key, VALUE_OVERRIDE, 0, winreg.REG_SZ, value)
        notify_change()


def enable_pac(pac_url: str) -> bool:
    if not supported():
        return False
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE
        ) as key:
            winreg.SetValueEx(key, VALUE_ENABLE, 0, winreg.REG_DWORD, 0)
            with contextlib.suppress(FileNotFoundError):
                winreg.DeleteValue(key, VALUE_SERVER)
            winreg.SetValueEx(key, VALUE_AUTOCONFIG, 0, winreg.REG_SZ, pac_url)
        notify_change()
        return True
    except OSError:
        return False


def restore_auto_config(snapshot: dict) -> None:
    if not supported() or not snapshot:
        return
    with contextlib.suppress(OSError):
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_SET_VALUE
        ) as key:
            enabled = snapshot.get(VALUE_ENABLE)
            winreg.SetValueEx(key, VALUE_ENABLE, 0, winreg.REG_DWORD, int(enabled or 0))
            for name in (VALUE_SERVER, VALUE_AUTOCONFIG, VALUE_OVERRIDE):
                if name not in snapshot:
                    continue
                value = snapshot.get(name)
                if value is None:
                    with contextlib.suppress(FileNotFoundError):
                        winreg.DeleteValue(key, name)
                else:
                    winreg.SetValueEx(key, name, 0, winreg.REG_SZ, str(value))
        notify_change()


def enable_system_proxy(port: int) -> bool:
    if not supported():
        return False
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE
        ) as key:
            winreg.SetValueEx(key, VALUE_ENABLE, 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(key, VALUE_SERVER, 0, winreg.REG_SZ, f"127.0.0.1:{port}")
            with contextlib.suppress(FileNotFoundError):
                winreg.DeleteValue(key, VALUE_AUTOCONFIG)
            winreg.SetValueEx(key, VALUE_OVERRIDE, 0, winreg.REG_SZ, "<local>")
        notify_change()
        return True
    except OSError:
        return False



def _run_powershell(script: str, timeout: float = 25.0) -> tuple[bool, str]:
    if not supported():
        return False, ""
    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=0x08000000,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    return proc.returncode == 0, (proc.stdout or "").strip()


IPV6_BACKUP_DNS = "2400:3200::1"


def dns_snapshot() -> list[dict] | None:
    script = (
        "$ErrorActionPreference='Stop';"
        'Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=TRUE" |'
        " Select-Object InterfaceIndex,DHCPEnabled,DNSServerSearchOrder |"
        " ConvertTo-Json -Compress -Depth 3"
    )
    ok, out = _run_powershell(script)
    if not ok:
        return None
    if not out:
        return []
    try:
        payload = json.loads(out)
    except ValueError:
        return None
    if isinstance(payload, dict):
        payload = [payload]
    if not isinstance(payload, list):
        return None
    snapshot: list[dict] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        try:
            index = int(item.get("InterfaceIndex") or 0)
        except (TypeError, ValueError):
            continue
        if index <= 0:
            continue
        servers = item.get("DNSServerSearchOrder") or []
        if isinstance(servers, str):
            servers = [servers]
        clean = [str(value).strip() for value in servers if str(value).strip()]
        snapshot.append(
            {
                "index": index,
                "dhcp": bool(item.get("DHCPEnabled")),
                "servers": clean,
            }
        )
    return snapshot


def _set_dns_script(snapshot: list[dict], servers: tuple[str, ...] | None) -> str:
    lines = ["$ErrorActionPreference='Stop'"]
    for item in snapshot:
        index = int(item.get("index") or 0)
        if index <= 0:
            continue
        if servers is None:
            original = [str(value) for value in item.get("servers") or []]
            if original:
                joined = ",".join(f"'{value}'" for value in original)
                lines.append(
                    f"Set-DnsClientServerAddress -InterfaceIndex {index} "
                    f"-ServerAddresses @({joined})"
                )
            else:
                lines.append(
                    f"Set-DnsClientServerAddress -InterfaceIndex {index} -ResetServerAddresses"
                )
        else:
            joined = ",".join(f"'{value}'" for value in servers)
            lines.append(
                f"Set-DnsClientServerAddress -InterfaceIndex {index} "
                f"-ServerAddresses @({joined})"
            )
    return ";".join(lines)


def dns_apply(snapshot: list[dict], server: str = "127.0.0.1", backup: str = "223.5.5.5") -> bool:
    if not supported() or not snapshot:
        return False
    ok, _out = _run_powershell(
        _set_dns_script(snapshot, (server, backup, "::1", IPV6_BACKUP_DNS))
    )
    if ok:
        flush_dns()
    return ok


def dns_restore(snapshot: list[dict]) -> bool:
    if not supported() or not snapshot:
        return False
    ok, _out = _run_powershell(_set_dns_script(snapshot, None))
    if ok:
        flush_dns()
    return ok


def _git_run(args: list[str]) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["git", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=0x08000000 if supported() else 0,
        )
    except (OSError, subprocess.SubprocessError):
        return False, ""
    output = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode == 0, output.strip()


def git_available() -> bool:
    ok, _ = _git_run(["--version"])
    return ok


def git_sslverify() -> str | None:
    ok, out = _git_run(["config", "--global", "--get", "http.sslverify"])
    return out if ok and out else None


def set_git_sslverify(value: str | None) -> None:
    if value is None:
        _git_run(["config", "--global", "--unset-all", "http.sslverify"])
    else:
        _git_run(["config", "--global", "http.sslverify", value])


GIT_PROXY_KEYS = (
    "http.https://github.com/.proxy",
    "https.https://github.com/.proxy",
    "http.https://codeload.github.com/.proxy",
    "https.https://codeload.github.com/.proxy",
)


def git_proxy_snapshot() -> dict[str, str | None]:
    snap: dict[str, str | None] = {}
    for key in GIT_PROXY_KEYS:
        ok, out = _git_run(["config", "--global", "--get", key])
        snap[key] = out if ok and out else None
    return snap


def git_proxy_apply(port: int) -> None:
    value = f"http://127.0.0.1:{port}"
    for key in GIT_PROXY_KEYS:
        _git_run(["config", "--global", key, value])


def git_proxy_restore(snap: dict[str, str | None]) -> None:
    for key, value in snap.items():
        if value is None:
            _git_run(["config", "--global", "--unset-all", key])
        else:
            _git_run(["config", "--global", key, value])


AUTOSTART_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_NAME = "GHX"
AUTOSTART_TASK_NAME = "GHX"


def autostart_supported() -> bool:
    return supported()


def _autostart_command() -> str:
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"'
    interpreter = Path(sys.executable)
    windowed = interpreter.with_name("pythonw.exe")
    if windowed.is_file():
        interpreter = windowed
    script = Path(sys.argv[0]).resolve()
    if not script.is_file():
        script = Path(__file__).with_name("main.py").resolve()
    return f'"{interpreter}" "{script}"'


def is_elevated() -> bool:
    if not supported():
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run_schtasks(args: list[str]) -> bool:
    if not supported():
        return False
    try:
        proc = subprocess.run(
            ["schtasks", *args],
            capture_output=True,
            timeout=20,
            creationflags=0x08000000,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def autostart_task_exists() -> bool:
    return _run_schtasks(["/Query", "/TN", AUTOSTART_TASK_NAME])


def _run_key_set(enabled: bool) -> bool:
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, AUTOSTART_KEY, 0, winreg.KEY_SET_VALUE
        ) as key:
            if enabled:
                winreg.SetValueEx(
                    key, AUTOSTART_NAME, 0, winreg.REG_SZ, _autostart_command()
                )
            else:
                with contextlib.suppress(FileNotFoundError):
                    winreg.DeleteValue(key, AUTOSTART_NAME)
        return True
    except OSError:
        return False


def autostart_enabled() -> bool:
    if not supported():
        return False
    if autostart_task_exists():
        return True
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_KEY) as key:
            value = winreg.QueryValueEx(key, AUTOSTART_NAME)[0]
        return bool(str(value).strip())
    except (OSError, ValueError):
        return False


def set_autostart(enabled: bool) -> bool:
    if not supported():
        return False
    if not enabled:
        _run_schtasks(["/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"])
        return _run_key_set(False)
    if is_elevated() and _run_schtasks(
        [
            "/Create", "/F", "/TN", AUTOSTART_TASK_NAME,
            "/SC", "ONLOGON", "/RL", "HIGHEST",
            "/TR", _autostart_command(),
        ]
    ):
        _run_key_set(False)
        return True
    return _run_key_set(True)


def save_state(payload: dict) -> None:
    data = dict(payload)
    data["pid"] = os.getpid()
    data["at"] = time.time()
    _write_json(STATE_FILE, data)


def load_state() -> dict | None:
    return _read_backup(STATE_FILE)


def clear_state() -> None:
    with contextlib.suppress(OSError):
        STATE_FILE.unlink()


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if supported():
        try:
            handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)
            if handle:
                ctypes.windll.kernel32.CloseHandle(handle)
                return True
            return False
        except Exception:
            return True
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _write_json(path: Path, payload: dict) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = f"{path}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    except OSError:
        pass


def _read_backup(path: Path) -> dict | None:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return None
    return data if isinstance(data, dict) else None


_ERROR_ALREADY_EXISTS = 183
_INSTANCE_HANDLE = None


def acquire_single_instance(name: str = r"Local\ghx-single") -> bool:
    global _INSTANCE_HANDLE
    if not supported():
        return True
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.CreateMutexW(None, False, name)
        if not handle:
            return True
        if ctypes.get_last_error() == _ERROR_ALREADY_EXISTS:
            kernel32.CloseHandle(handle)
            return False
        _INSTANCE_HANDLE = handle
        return True
    except Exception:
        return True
