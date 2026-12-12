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
def _harden(path: Path) -> None:
    if sys.platform == "win32":
        user = os.environ.get("USERNAME") or ""
        if not user:
            return
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run(
                ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:F"],
                capture_output=True,
                timeout=15,
                creationflags=_no_window(),
            )
    else:
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
def _harden_existing() -> None:
    marker = config.CA_DIR / HARDEN_MARKER
    if marker.is_file():
        return
    targets = [config.CA_KEY_FILE]
    if config.LEAF_DIR.is_dir():
        targets.extend(sorted(config.LEAF_DIR.glob("*.key")))
    for path in targets:
        if path.is_file():
            _harden(path)
    with contextlib.suppress(OSError):
        marker.write_text("private keys restricted to current user\n", encoding="ascii")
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
        self._thumbprint = ""
    def ensure_ca(self) -> bool:
        config.CA_DIR.mkdir(parents=True, exist_ok=True)
        config.LEAF_DIR.mkdir(parents=True, exist_ok=True)
        _harden_existing()
        if config.CA_CERT_FILE.is_file() and config.CA_KEY_FILE.is_file():
            _harden(config.CA_KEY_FILE)
            return False
        if not self.openssl:
            raise CertError("找不到 openssl，无法生成本机证书")
        with self._lock:
            if config.CA_CERT_FILE.is_file() and config.CA_KEY_FILE.is_file():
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
        ok = False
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
                ok = True
        return ok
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
    def _ensure_leaf(self, name: str) -> tuple[Path, Path]:
        crt = config.LEAF_DIR / f"{_safe_name(name)}.crt"
        key = config.LEAF_DIR / f"{_safe_name(name)}.key"
        if crt.is_file() and key.is_file():
            if time.time() - crt.stat().st_mtime < LEAF_RENEW_AFTER:
                return crt, key
        if not self.openssl:
            raise CertError("找不到 openssl，无法签发域名证书")
        if not (config.CA_CERT_FILE.is_file() and config.CA_KEY_FILE.is_file()):
            raise CertError("根证书不存在")
        if name == FALLBACK_NAME:
            names = list(dict.fromkeys((*config.HOSTS_DOMAINS, *config.WILDCARD_DOMAINS, "localhost")))
        else:
            names = [name]
            if name.startswith("*."):
                names.append(name[2:])
        stem = _safe_name(name)
        csr = config.LEAF_DIR / f"{stem}.csr"
        ext = config.LEAF_DIR / f"{stem}.ext"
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
                    "-keyout", str(key), "-out", str(csr),
                ]
            )
            _run(
                [
                    self.openssl, "x509", "-req", "-in", str(csr),
                    "-CA", str(config.CA_CERT_FILE),
                    "-CAkey", str(config.CA_KEY_FILE),
                    "-set_serial", "0x" + secrets.token_hex(16),
                    "-days", str(LEAF_DAYS), "-sha256",
                    "-extfile", str(ext), "-out", str(crt),
                ]
            )
        finally:
            for path in (csr, ext):
                with contextlib.suppress(OSError):
                    path.unlink()
        _harden(key)
        return crt, key
    def _pick_name(self, domain: str) -> str:
        if domain in config.HOSTS_DOMAINS:
            return domain
        for pattern in config.WILDCARD_PATTERNS:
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
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(crt), str(key))
            with contextlib.suppress(NotImplementedError):
                ctx.set_alpn_protocols(["http/1.1"])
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
            names = {
                self._pick_name(name)
                for name in (*config.HOSTS_DOMAINS, *config.WILDCARD_DOMAINS)
            }
            pending = [
                name
                for name in names
                if name != FALLBACK_NAME and not self._fresh(name)
            ]
            if pending:
                with ThreadPoolExecutor(max_workers=6) as pool:
                    list(pool.map(self._ensure_leaf, pending))
        except Exception:
            pass
    def _fresh(self, name: str) -> bool:
        crt = config.LEAF_DIR / f"{_safe_name(name)}.crt"
        key = config.LEAF_DIR / f"{_safe_name(name)}.key"
        if not (crt.is_file() and key.is_file()):
            return False
        return time.time() - crt.stat().st_mtime < LEAF_RENEW_AFTER
    def server_context(self) -> ssl.SSLContext:
        if self._server_ctx is not None:
            return self._server_ctx
        with self._lock:
            if self._server_ctx is not None:
                return self._server_ctx
            fallback = self.context_for(FALLBACK_NAME)
            crt = config.LEAF_DIR / f"{_safe_name(FALLBACK_NAME)}.crt"
            key = config.LEAF_DIR / f"{_safe_name(FALLBACK_NAME)}.key"
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(crt), str(key))
            with contextlib.suppress(NotImplementedError):
                ctx.set_alpn_protocols(["http/1.1"])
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
        with contextlib.suppress(NotImplementedError):
            ctx.set_alpn_protocols(["http/1.1"])
        self._client_ctx = ctx
        return ctx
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
