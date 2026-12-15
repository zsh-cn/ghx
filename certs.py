from __future__ import annotations
import contextlib
import hashlib
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import config
CA_DAYS = 3650
LEAF_DAYS = 365
LEAF_RENEW_AFTER = 300 * 86400
FALLBACK_NAME = "ghx-local"
GEN_SLOTS = threading.Semaphore(6)
class CertError(RuntimeError):
    pass
def find_openssl() -> str | None:
    for base in (getattr(sys, "_MEIPASS", None), str(config.app_dir())):
        if not base:
            continue
        for name in ("openssl.exe", "openssl/openssl.exe"):
            path = Path(base) / name
            if path.is_file():
                return str(path)
    found = shutil.which("openssl")
    if found:
        return found
    candidates: list[Path] = []
    try:
        exec_path = subprocess.run(
            ["git", "--exec-path"],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=_no_window(),
        )
        if exec_path.returncode == 0 and exec_path.stdout.strip():
            root = Path(exec_path.stdout.strip()).parent.parent
            candidates += [
                root / "ucrt64" / "bin" / "openssl.exe",
                root / "usr" / "bin" / "openssl.exe",
                root / "mingw64" / "bin" / "openssl.exe",
            ]
    except (OSError, subprocess.SubprocessError):
        pass
    for base in (
        r"C:\Program Files\Git",
        r"C:\Program Files (x86)\Git",
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\Git"),
    ):
        if base and "%" not in base:
            candidates.append(Path(base) / "ucrt64" / "bin" / "openssl.exe")
            candidates.append(Path(base) / "usr" / "bin" / "openssl.exe")
            candidates.append(Path(base) / "mingw64" / "bin" / "openssl.exe")
    for path in candidates:
        if path.is_file():
            return str(path)
    return None
def _no_window() -> int:
    return 0x08000000 if sys.platform == "win32" else 0
def _openssl_env() -> dict[str, str]:
    env = os.environ.copy()
    base = Path(getattr(sys, "_MEIPASS", None) or config.app_dir())
    for candidate in (base / "openssl" / "openssl.cnf", base / "openssl.cnf"):
        if candidate.is_file():
            env["OPENSSL_CONF"] = str(candidate)
            break
    return env
def _run(args: list[str], *, timeout: float = 60.0) -> str:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=_no_window(),
            env=_openssl_env(),
        )
    except FileNotFoundError as exc:
        raise CertError("找不到 openssl，请安装 Git for Windows 后重试") from exc
    except subprocess.TimeoutExpired as exc:
        raise CertError("openssl 执行超时") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        raise CertError(detail[-1] if detail else "openssl 执行失败")
    return proc.stdout
def _safe_name(domain: str) -> str:
    name = domain.lower().strip(".")
    name = name.replace("*.", "wildcard.")
    return re.sub(r"[^a-z0-9._-]", "_", name) or FALLBACK_NAME
HARDEN_MARKER = ".hardened"
def _system_tool(name: str) -> str | None:
    if sys.platform == "win32":
        root = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
        for folder in ("System32", "Sysnative"):
            candidate = Path(root) / folder / f"{name}.exe"
            if candidate.is_file():
                return str(candidate)
    return shutil.which(name)
def _current_user_sid() -> str | None:
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes
        class _SidAndAttributes(ctypes.Structure):
            _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]
        class _TokenUser(ctypes.Structure):
            _fields_ = [("User", _SidAndAttributes)]
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        advapi32.OpenProcessToken.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)
        ]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
            wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        advapi32.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)
        ]
        advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)
        ):
            return None
        try:
            size = wintypes.DWORD(0)
            advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
            if size.value <= 0:
                return None
            buf = ctypes.create_string_buffer(size.value)
            if not advapi32.GetTokenInformation(
                token, 1, buf, size, ctypes.byref(size)
            ):
                return None
            sid = ctypes.cast(buf, ctypes.POINTER(_TokenUser)).contents.User.Sid
        finally:
            kernel32.CloseHandle(token)
        text = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            return None
        try:
            return str(text.value) if text.value else None
        finally:
            kernel32.LocalFree(text)
    except Exception:
        return None
def _principal_spec() -> str | None:
    sid = _current_user_sid()
    if sid:
        return f"*{sid}:F"
    user = os.environ.get("USERNAME") or ""
    return f"{user}:F" if user else None
def _icacls(args: list[str]) -> bool:
    tool = _system_tool("icacls")
    if not tool:
        return False
    try:
        proc = subprocess.run(
            [tool, *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
            creationflags=_no_window(),
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0
def _readable(path: Path) -> bool:
    try:
        with open(path, "rb") as handle:
            handle.read(1)
        return True
    except OSError:
        return False
def _harden(path: Path) -> bool:
    if not path.is_file():
        return False
    if sys.platform != "win32":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
        return _readable(path)
    spec = _principal_spec()
    if not spec:
        return _readable(path)
    if not _icacls([str(path), "/grant:r", spec]):
        return _readable(path)
    if not _icacls([str(path), "/inheritance:r"]) or not _readable(path):
        _icacls([str(path), "/reset"])
        if not _readable(path):
            _icacls([str(path), "/grant", spec])
        return _readable(path)
    return True
def _repair_access(path: Path) -> bool:
    if not path.is_file():
        return False
    if _readable(path):
        return True
    if sys.platform != "win32":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
        return _readable(path)
    spec = _principal_spec()
    if spec:
        _icacls([str(path), "/grant", spec])
    if _readable(path):
        return True
    _icacls([str(path), "/reset"])
    if _readable(path):
        return True
    if spec:
        _icacls([str(path), "/grant", spec])
    return _readable(path)
def _harden_existing() -> None:
    marker = config.CA_DIR / HARDEN_MARKER
    if marker.is_file():
        _repair_access(config.CA_KEY_FILE)
        return
    targets = [config.CA_KEY_FILE]
    if config.LEAF_DIR.is_dir():
        targets.extend(sorted(config.LEAF_DIR.glob("*.key")))
    all_ok = True
    for path in targets:
        if path.is_file() and not _harden(path):
            all_ok = False
    if all_ok:
        with contextlib.suppress(OSError):
            marker.write_text("private keys restricted to current user\n", encoding="ascii")
_SAN_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_SAN_NAME = re.compile(rf"^(?:\*\.)?{_SAN_LABEL}(?:\.{_SAN_LABEL})+$")
def _san_names(items) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        name = str(item or "").strip().lower().rstrip(".")
        if not name or len(name) > 253 or name in seen:
            continue
        if not _SAN_NAME.match(name):
            continue
        seen.add(name)
        result.append(name)
    return result
class CertService:
    def __init__(self, domain_set: config.DomainSet | None = None) -> None:
        self.domain_set = domain_set or config.DomainSet()
        self.openssl = find_openssl()
        self._contexts: dict[str, ssl.SSLContext] = {}
        self._lock = threading.RLock()
        self._gen_lock = threading.Lock()
        self._server_ctx: ssl.SSLContext | None = None
        self._client_ctx: ssl.SSLContext | None = None
        self._pending: set[str] = set()
        self._leaf_locks: dict[str, threading.Lock] = {}
        self._thumbprint = ""
        exact = {host.lower().rstrip(".") for host in config.HOSTS_DOMAINS}
        exact.update(name for name in self.domain_set.patterns if "*" not in name)
        self._exact_names = exact
        wildcards: dict[str, config.DomainPattern] = {}
        for name in (*config.WILDCARD_DOMAINS, *self.domain_set.patterns):
            if "*" in name and name not in wildcards:
                wildcards[name] = config.DomainPattern(name)
        self._wildcards = sorted(
            wildcards.values(),
            key=lambda pattern: (pattern.key[0], pattern.key[1]),
            reverse=True,
        )
    def ensure_ca(self) -> bool:
        config.CA_DIR.mkdir(parents=True, exist_ok=True)
        config.LEAF_DIR.mkdir(parents=True, exist_ok=True)
        _harden_existing()
        if self._ca_ready():
            _harden(config.CA_KEY_FILE)
            return False
        if not self.openssl:
            raise CertError("找不到 openssl，无法生成本机证书")
        with self._lock:
            if self._ca_ready():
                _harden(config.CA_KEY_FILE)
                return False
            for path in (config.CA_CERT_FILE, config.CA_KEY_FILE):
                with contextlib.suppress(OSError):
                    path.unlink()
            _run(
                [
                    self.openssl, "req", "-x509", "-newkey", "rsa:2048",
                    "-sha256", "-nodes", "-days", str(CA_DAYS),
                    "-subj", config.CA_SUBJECT,
                    "-keyout", str(config.CA_KEY_FILE),
                    "-out", str(config.CA_CERT_FILE),
                    "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
                    "-addext", "keyUsage=critical,digitalSignature,keyCertSign,cRLSign",
                    "-addext", "subjectKeyIdentifier=hash",
                ]
            )
            _harden(config.CA_KEY_FILE)
            return True
    @staticmethod
    def _ca_ready() -> bool:
        if not (config.CA_CERT_FILE.is_file() and config.CA_KEY_FILE.is_file()):
            return False
        if not (_readable(config.CA_CERT_FILE) or _repair_access(config.CA_CERT_FILE)):
            return False
        if not (_readable(config.CA_KEY_FILE) or _repair_access(config.CA_KEY_FILE)):
            return False
        return True
    def install_trust(self) -> bool:
        if not config.CA_CERT_FILE.is_file():
            return False
        certutil = shutil.which("certutil")
        if not certutil:
            return False
        thumb = self.thumbprint()
        if thumb and self._in_store(certutil, thumb):
            return True
        for extra in (["-user", "Root"], ["Root"]):
            try:
                proc = subprocess.run(
                    [certutil, "-addstore", "-f", *extra, str(config.CA_CERT_FILE)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                    creationflags=_no_window(),
                )
            except (OSError, subprocess.SubprocessError):
                continue
            if proc.returncode == 0:
                return True
        return False
    def _in_store(self, certutil: str, thumb: str) -> bool:
        for extra in (["-user"], []):
            try:
                proc = subprocess.run(
                    [certutil, *extra, "-verifystore", "Root", thumb],
                    capture_output=True,
                    timeout=20,
                    creationflags=_no_window(),
                )
            except (OSError, subprocess.SubprocessError):
                continue
            if proc.returncode == 0:
                return True
        return False
    def remove_trust(self) -> bool:
        certutil = shutil.which("certutil")
        if not certutil:
            return False
        thumb = self.thumbprint()
        names = [name for name in (thumb, "GHX") if name]
        for extra in (["-user"], []):
            for name in names:
                try:
                    subprocess.run(
                        [certutil, *extra, "-delstore", "Root", name],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=30,
                        creationflags=_no_window(),
                    )
                except (OSError, subprocess.SubprocessError):
                    continue
        if thumb:
            return not self._in_store(certutil, thumb)
        return True
    def thumbprint(self) -> str:
        if self._thumbprint:
            return self._thumbprint
        with contextlib.suppress(Exception):
            der = ssl.PEM_cert_to_DER_cert(config.CA_CERT_FILE.read_text("ascii"))
            self._thumbprint = hashlib.sha1(der).hexdigest().upper()
        return self._thumbprint
    def _leaf_lock(self, name: str) -> threading.Lock:
        with self._lock:
            lock = self._leaf_locks.get(name)
            if lock is None:
                lock = self._leaf_locks[name] = threading.Lock()
            return lock
    def _names_for(self, name: str) -> list[str]:
        if name == FALLBACK_NAME:
            items = [
                *config.HOSTS_DOMAINS,
                *config.WILDCARD_DOMAINS,
                *self.domain_set.patterns,
                "localhost",
            ]
            names = _san_names(items)
            if "localhost" not in names:
                names.append("localhost")
            return names or [FALLBACK_NAME]
        names = _san_names([name])
        if name.startswith("*.") and len(names) == 1:
            base = _san_names([name[2:]])
            if base:
                names = [names[0], base[0]]
        return names or [FALLBACK_NAME]
    def _meta_path(self, name: str) -> Path:
        return config.LEAF_DIR / f"{_safe_name(name)}.san"
    @staticmethod
    def _ca_stamp() -> str:
        try:
            return hashlib.sha1(config.CA_CERT_FILE.read_bytes()).hexdigest()
        except OSError:
            return ""
    def _signature_for(self, name: str) -> str:
        return "\n".join([f"ca={self._ca_stamp()}", f"name={name}", *self._names_for(name)])
    def _meta_matches(self, name: str) -> bool:
        try:
            text = self._meta_path(name).read_text(encoding="utf-8")
        except OSError:
            return False
        return text == self._signature_for(name)
    def _ensure_leaf(self, name: str, *, force: bool = False) -> tuple[Path, Path]:
        crt = config.LEAF_DIR / f"{_safe_name(name)}.crt"
        key = config.LEAF_DIR / f"{_safe_name(name)}.key"
        meta = self._meta_path(name)
        with self._leaf_lock(name):
            if not force and crt.is_file() and key.is_file():
                if not (_readable(crt) and _readable(key)):
                    _repair_access(crt)
                    _repair_access(key)
                try:
                    fresh = time.time() - crt.stat().st_mtime < LEAF_RENEW_AFTER
                except OSError:
                    fresh = False
                if fresh and _readable(crt) and _readable(key) and self._meta_matches(name):
                    return crt, key
            if not self.openssl:
                raise CertError("找不到 openssl，无法签发域名证书")
            if not (config.CA_CERT_FILE.is_file() and config.CA_KEY_FILE.is_file()):
                raise CertError("根证书不存在")
            _repair_access(config.CA_CERT_FILE)
            _repair_access(config.CA_KEY_FILE)
            names = self._names_for(name)
            stem = _safe_name(name)
            config.LEAF_DIR.mkdir(parents=True, exist_ok=True)
            token = secrets.token_hex(4)
            csr = config.LEAF_DIR / f".{stem}.{token}.csr"
            ext = config.LEAF_DIR / f".{stem}.{token}.ext"
            key_tmp = config.LEAF_DIR / f".{stem}.{token}.key"
            crt_tmp = config.LEAF_DIR / f".{stem}.{token}.crt"
            ext.write_text(
                "\n".join(
                    [
                        "basicConstraints=critical,CA:FALSE",
                        "keyUsage=critical,digitalSignature,keyEncipherment",
                        "extendedKeyUsage=serverAuth,clientAuth",
                        "subjectAltName="
                        + ",".join(f"DNS:{item}" for item in names)
                        + ",IP:127.0.0.1,DNS:localhost",
                        "",
                    ]
                ),
                encoding="ascii",
            )
            try:
                _run(
                    [
                        self.openssl, "req", "-new", "-newkey", "rsa:2048",
                        "-sha256", "-nodes", "-subj", f"/CN={names[0]}",
                        "-keyout", str(key_tmp), "-out", str(csr),
                    ]
                )
                _run(
                    [
                        self.openssl, "x509", "-req", "-in", str(csr),
                        "-CA", str(config.CA_CERT_FILE),
                        "-CAkey", str(config.CA_KEY_FILE),
                        "-set_serial", "0x" + secrets.token_hex(16),
                        "-days", str(LEAF_DAYS), "-sha256",
                        "-extfile", str(ext), "-out", str(crt_tmp),
                    ]
                )
                _harden(key_tmp)
                os.replace(key_tmp, key)
                os.replace(crt_tmp, crt)
                with contextlib.suppress(OSError):
                    meta.write_text(self._signature_for(name), encoding="utf-8")
            finally:
                for path in (csr, ext, key_tmp, crt_tmp):
                    with contextlib.suppress(OSError):
                        path.unlink()
            return crt, key
    @staticmethod
    def _discard_leaf(crt: Path, key: Path) -> None:
        for path in (crt, key):
            with contextlib.suppress(OSError):
                path.unlink()
        meta = crt.with_suffix(".san")
        with contextlib.suppress(OSError):
            meta.unlink()
    @staticmethod
    def _load_server_context(crt: Path, key: Path) -> ssl.SSLContext:
        def build() -> ssl.SSLContext:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(crt), str(key))
            return ctx
        try:
            ctx = build()
        except PermissionError:
            _repair_access(crt)
            _repair_access(key)
            ctx = build()
        with contextlib.suppress(NotImplementedError):
            ctx.set_alpn_protocols(["http/1.1"])
        return ctx
    def _pick_name(self, domain: str) -> str:
        domain = (domain or "").strip().lower().rstrip(".")
        if domain and domain in self._exact_names:
            return domain
        for pattern in self._wildcards:
            if pattern.match(domain):
                return pattern.text
        return FALLBACK_NAME
    def context_for(self, domain: str) -> ssl.SSLContext:
        domain = (domain or "").strip().lower().rstrip(".")
        name = self._pick_name(domain) if domain else FALLBACK_NAME
        with self._lock:
            cached = self._contexts.get(name)
            if cached is not None:
                return cached
        with self._gen_lock:
            with self._lock:
                cached = self._contexts.get(name)
                if cached is not None:
                    return cached
            crt, key = self._ensure_leaf(name)
            try:
                ctx = self._load_server_context(crt, key)
            except (OSError, ssl.SSLError) as exc:
                self._discard_leaf(crt, key)
                try:
                    crt, key = self._ensure_leaf(name, force=True)
                    ctx = self._load_server_context(crt, key)
                except (OSError, ssl.SSLError) as again:
                    raise CertError(f"加载 {name} 的证书失败：{again}") from exc
            with self._lock:
                self._contexts[name] = ctx
            return ctx
    def prepare(self, domain: str) -> None:
        domain = (domain or "").strip().lower().rstrip(".")
        if not domain or not self.domain_set.match(domain):
            return
        with contextlib.suppress(Exception):
            self.context_for(domain)
    def _cached_for(self, domain: str) -> ssl.SSLContext | None:
        try:
            name = self._pick_name(domain) if domain else FALLBACK_NAME
        except Exception:
            name = FALLBACK_NAME
        with self._lock:
            return self._contexts.get(name)
    def cached_context(self, domain: str) -> ssl.SSLContext | None:
        return self._cached_for(domain)
    def server_ready(self) -> bool:
        return self._server_ctx is not None
    def covered_by_fallback(self, domain: str) -> bool:
        try:
            return self._pick_name(domain) != FALLBACK_NAME
        except Exception:
            return False
    def prepare_soon(self, domain: str) -> None:
        domain = (domain or "").strip().lower().rstrip(".")
        if not domain:
            return
        try:
            name = self._pick_name(domain)
        except Exception:
            return
        with self._lock:
            if name in self._contexts or name in self._pending:
                return
            self._pending.add(name)
        threading.Thread(
            target=self._prepare_pending,
            args=(domain, name),
            name="ghx-cert",
            daemon=True,
        ).start()
    def _prepare_pending(self, domain: str, name: str) -> None:
        try:
            with contextlib.suppress(Exception):
                with GEN_SLOTS:
                    self._ensure_leaf(name)
            self.context_for(domain)
        except Exception:
            pass
        finally:
            with self._lock:
                self._pending.discard(name)
    def prewarm(self) -> None:
        self._ensure_leaf(FALLBACK_NAME)
        threading.Thread(target=self._prewarm_rest, name="ghx-cert-prewarm", daemon=True).start()
    def _prewarm_rest(self) -> None:
        try:
            candidates = (
                *config.HOSTS_DOMAINS,
                *config.WILDCARD_DOMAINS,
                *self.domain_set.patterns,
            )
            names = {self._pick_name(name) for name in candidates}
            pending = [
                name
                for name in names
                if name != FALLBACK_NAME and not self._fresh(name)
            ]
            if pending:
                def generate(host: str) -> None:
                    with contextlib.suppress(Exception):
                        self._ensure_leaf(host)
                with ThreadPoolExecutor(max_workers=6) as pool:
                    list(pool.map(generate, pending))
        except Exception:
            pass
    def _fresh(self, name: str) -> bool:
        crt = config.LEAF_DIR / f"{_safe_name(name)}.crt"
        key = config.LEAF_DIR / f"{_safe_name(name)}.key"
        if not (crt.is_file() and key.is_file()):
            return False
        try:
            fresh = time.time() - crt.stat().st_mtime < LEAF_RENEW_AFTER
        except OSError:
            return False
        return fresh and self._meta_matches(name)
    def server_context(self) -> ssl.SSLContext:
        if self._server_ctx is not None:
            return self._server_ctx
        with self._lock:
            if self._server_ctx is not None:
                return self._server_ctx
            fallback = self.context_for(FALLBACK_NAME)
            crt = config.LEAF_DIR / f"{_safe_name(FALLBACK_NAME)}.crt"
            key = config.LEAF_DIR / f"{_safe_name(FALLBACK_NAME)}.key"
            try:
                ctx = self._load_server_context(crt, key)
            except PermissionError:
                _repair_access(crt)
                _repair_access(key)
                ctx = self._load_server_context(crt, key)
            def on_sni(
                sslobj: ssl.SSLObject, servername: str | None, _ctx: ssl.SSLContext
            ) -> None:
                if not servername:
                    sslobj.context = fallback
                    return
                cached = self._cached_for(servername)
                if cached is None:
                    self.prepare_soon(servername)
                sslobj.context = cached or fallback
            ctx.set_servername_callback(on_sni)
            self._server_ctx = ctx
            return ctx
    def client_context(self) -> ssl.SSLContext:
        if self._client_ctx is not None:
            return self._client_ctx
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_default_certs()
        extra = _system_store_pems()
        if extra:
            with contextlib.suppress(Exception):
                ctx.load_verify_locations(cadata=extra)
        env_file = os.environ.get("SSL_CERT_FILE")
        if env_file and Path(env_file).is_file():
            with contextlib.suppress(OSError, ssl.SSLError):
                ctx.load_verify_locations(cafile=env_file)
        with contextlib.suppress(NotImplementedError):
            ctx.set_alpn_protocols(["http/1.1"])
        self._client_ctx = ctx
        return ctx
def _system_store_pems() -> str:
    if sys.platform != "win32":
        return ""
    chunks: list[str] = []
    seen: set[bytes] = set()
    for store in ("ROOT", "CA"):
        try:
            entries = ssl.enum_certificates(store)
        except Exception:
            continue
        for der, encoding, _trust in entries:
            if encoding != "x509_asn" or not der:
                continue
            raw = bytes(der)
            if raw in seen:
                continue
            seen.add(raw)
            try:
                chunks.append(ssl.DER_cert_to_PEM_cert(raw))
            except Exception:
                continue
    return "".join(chunks)
def cert_names(cert: dict | None) -> list[str]:
    if not cert:
        return []
    names: list[str] = []
    for kind, value in cert.get("subjectAltName", ()):
        if kind in ("DNS", "IP Address"):
            names.append(str(value).lower())
    for item in cert.get("subject", ()):
        for key, value in item:
            if key == "commonName":
                names.append(str(value).lower())
    return names
def name_matches(names: list[str], domain: str) -> bool:
    domain = domain.lower().rstrip(".")
    for name in names:
        name = name.lower().rstrip(".")
        if name == domain:
            return True
        if name.startswith("*."):
            base = name[1:]
            if domain.endswith(base) and domain.count(".") == name.count("."):
                return True
    return False
def _site(name: str) -> str:
    parts = [part for part in name.lower().strip(".").split(".") if part]
    if name.startswith("*."):
        parts = parts[1:]
    return ".".join(parts[-2:]) if len(parts) >= 2 else ".".join(parts)
def name_matches_family(names: list[str], domain: str) -> bool:
    site = _site(domain)
    if not site:
        return False
    for name in names:
        if _site(name) == site:
            return True
    return False
def verify_peer(names: list[str], domain: str, allow_family: bool = False) -> bool:
    if name_matches(names, domain):
        return True
    return bool(allow_family) and name_matches_family(names, domain)
