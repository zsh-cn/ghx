
from __future__ import annotations

import contextlib
import ipaddress
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

import config

PROJECTS_VERSION = 1


def _as_list(value: object) -> list[str]:
    if isinstance(value, str):
        items = value.replace(";", "\n").replace(",", "\n").splitlines()
    elif isinstance(value, (list, tuple)):
        items = [str(item) for item in value]
    else:
        return []
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        name = str(item).strip().lower().rstrip(".")
        if name and name not in seen:
            seen.add(name)
            result.append(name)
    return result


def _as_bool(value: object, fallback: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("1", "true", "yes", "on", "启用", "是"):
            return True
        if text in ("0", "false", "no", "off", "禁用", "否"):
            return False
    if isinstance(value, (int, float)):
        return bool(value)
    return fallback


def _as_sni(value: object) -> str | bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return "@domain"
    text = str(value).strip()
    if not text:
        return "@domain"
    if text.lower() in ("false", "off", "no", "0"):
        return False
    if text.lower() in ("true", "on", "yes", "1"):
        return "@domain"
    return text


def _as_int(value: object, fallback: int) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return fallback


def _as_float(value: object, fallback: float) -> float:
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return fallback


@dataclass
class ProjectItem:

    name: str
    match: list[str] = field(default_factory=list)
    listen: list[str] = field(default_factory=list)
    forward: str = ""
    sni: str | bool = "@domain"
    ignore_cert: bool = False
    port: int = config.HTTPS_PORT_BASE
    ip: str = ""
    timeout: float = 0.0
    status: int = 0
    content_type: str = ""
    content: str = ""
    enabled: bool = True
    order: int = 0

    def hosts_domains(self) -> list[str]:
        names = self.listen or [name for name in self.match if "*" not in name]
        return [name for name in names if "*" not in name]

    def as_config(self) -> config.DomainConfig:
        sni = _as_sni(self.sni)
        address = ""
        with contextlib.suppress(ValueError):
            address = str(ipaddress.ip_address(self.ip.strip())) if self.ip else ""
        return config.DomainConfig(
            tls_sni=sni is not False,
            tls_sni_pattern="" if sni is False else str(sni),
            tls_ignore_name_mismatch=bool(self.ignore_cert),
            ip=address,
            timeout=max(0.0, float(self.timeout or 0.0)),
            destination=(self.forward or "").strip().lower().rstrip("."),
            status=max(0, min(599, int(self.status or 0))),
            content_type=str(self.content_type or ""),
            content_value=str(self.content or ""),
        )

    def to_payload(self) -> dict:
        payload: dict = {
            "name": self.name,
            "match": list(self.match),
            "enabled": bool(self.enabled),
            "order": int(self.order),
        }
        if self.listen:
            payload["listen"] = list(self.listen)
        if self.forward:
            payload["forward"] = self.forward
        if self.sni != "@domain":
            payload["sni"] = self.sni
        if self.ignore_cert:
            payload["ignore_cert"] = True
        if self.port != config.HTTPS_PORT_BASE:
            payload["port"] = int(self.port)
        if self.ip:
            payload["ip"] = self.ip
        if self.timeout:
            payload["timeout"] = float(self.timeout)
        if self.status:
            payload["status"] = int(self.status)
        if self.content_type:
            payload["content_type"] = self.content_type
        if self.content:
            payload["content"] = self.content
        return payload

    @classmethod
    def from_payload(cls, payload: object, *, order: int = 0) -> "ProjectItem" | None:
        if isinstance(payload, str):
            name = payload.strip().lower().rstrip(".")
            return cls(name=name, match=[name], order=order) if name else None
        if not isinstance(payload, dict):
            return None
        match = _as_list(payload.get("match", payload.get("match_domain_names")))
        name = str(payload.get("name") or (match[0] if match else "")).strip()
        if not match and name:
            match = [name.strip().lower().rstrip(".")]
        if not name and not match:
            return None
        return cls(
            name=name or match[0],
            match=match,
            listen=_as_list(payload.get("listen", payload.get("listening_domain_names"))),
            forward=str(payload.get("forward", payload.get("forward_domain_names")) or "")
            .strip()
            .lower()
            .rstrip("."),
            sni=_as_sni(payload.get("sni", payload.get("fake_server_name", "@domain"))),
            ignore_cert=_as_bool(
                payload.get("ignore_cert", payload.get("ignore_ssl_cert_verification")),
                False,
            ),
            port=_as_int(payload.get("port"), config.HTTPS_PORT_BASE),
            ip=str(payload.get("ip") or "").strip(),
            timeout=_as_float(payload.get("timeout"), 0.0),
            status=_as_int(payload.get("status"), 0),
            content_type=str(payload.get("content_type") or ""),
            content=str(payload.get("content") or ""),
            enabled=_as_bool(payload.get("enabled", True), True),
            order=_as_int(payload.get("order"), order),
        )


@dataclass
class ProjectGroup:
    name: str
    order: int = 0
    items: list[ProjectItem] = field(default_factory=list)

    def enabled_items(self) -> list[ProjectItem]:
        return [item for item in self.items if item.enabled]

    def to_payload(self) -> dict:
        return {
            "name": self.name,
            "order": int(self.order),
            "items": [item.to_payload() for item in self.items],
        }


_DEFAULT_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "网页与 API",
        (
            "github.com",
            "www.github.com",
            "api.github.com",
            "gist.github.com",
            "uploads.github.com",
            "githubstatus.com",
            "central.github.com",
            "desktop.github.com",
            "vscode-auth.github.com",
            "alive.github.com",
            "github.dev",
        ),
    ),
    (
        "静态资源",
        (
            "github.githubassets.com",
            "avatars.githubusercontent.com",
            "camo.githubusercontent.com",
            "favicons.githubusercontent.com",
            "collector.github.com",
            "user-images.githubusercontent.com",
            "private-user-images.githubusercontent.com",
        ),
    ),
    (
        "代码与下载",
        (
            "raw.githubusercontent.com",
            "gist.githubusercontent.com",
            "codeload.github.com",
            "objects.githubusercontent.com",
            "media.githubusercontent.com",
            "release-assets.githubusercontent.com",
            "github-releases.githubusercontent.com",
            "github-registry-files.githubusercontent.com",
        ),
    ),
    (
        "包仓库",
        (
            "ghcr.io",
            "npm.pkg.github.com",
            "maven.pkg.github.com",
            "pkg-containers.githubusercontent.com",
        ),
    ),
    (
        "CI 与 Copilot",
        (
            "pipelines.actions.githubusercontent.com",
            "api.githubcopilot.com",
            "copilot-proxy.githubusercontent.com",
        ),
    ),
    (
        "旧版 Release 直链",
        (
            "github-cloud.s3.amazonaws.com",
            "github-production-release-asset-2e65be.s3.amazonaws.com",
            "github-production-user-asset-6210df.s3.amazonaws.com",
            "github-production-repository-file-5c1aeb.s3.amazonaws.com",
        ),
    ),
)

_WILDCARD_GROUP = "通配域名（仅 DNS 拦截 / 代理模式生效）"


def _builtin_config(host: str) -> config.DomainConfig:
    for pattern, cfg in sorted(
        config.DOMAIN_CONFIGS.items(),
        key=lambda kv: config.DomainPattern(kv[0]).key,
    ):
        if config.DomainPattern(pattern).match(host):
            return cfg
    return config.DEFAULT_DOMAIN_CONFIG


def _item_from_builtin(host: str, order: int) -> ProjectItem:
    cfg = _builtin_config(host)
    sni: str | bool = (
        (cfg.tls_sni_pattern or "@domain") if cfg.tls_sni else False
    )
    return ProjectItem(
        name=host,
        match=[host],
        listen=[host],
        sni=sni,
        ignore_cert=cfg.tls_ignore_name_mismatch,
        order=order,
    )


def default_groups() -> list[ProjectGroup]:
    known: set[str] = set()
    groups: list[ProjectGroup] = []
    order = 0
    for index, (name, domains) in enumerate(_DEFAULT_GROUPS):
        items: list[ProjectItem] = []
        for host in domains:
            if host in known:
                continue
            known.add(host)
            items.append(_item_from_builtin(host, order))
            order += 1
        groups.append(ProjectGroup(name=name, order=index, items=items))

    leftover = [host for host in config.HOSTS_DOMAINS if host not in known]
    if leftover:
        items = []
        for host in leftover:
            known.add(host)
            items.append(_item_from_builtin(host, order))
            order += 1
        groups.append(ProjectGroup(name="其它", order=len(groups), items=items))

    wildcards: list[ProjectItem] = []
    for index, pattern in enumerate(config.WILDCARD_DOMAINS):
        cfg = config.DOMAIN_CONFIGS.get(pattern, config.DEFAULT_DOMAIN_CONFIG)
        wildcards.append(
            ProjectItem(
                name=pattern,
                match=[pattern],
                listen=[],
                sni=(cfg.tls_sni_pattern or "@domain") if cfg.tls_sni else False,
                ignore_cert=cfg.tls_ignore_name_mismatch,
                order=index,
            )
        )
    if wildcards:
        groups.append(
            ProjectGroup(name=_WILDCARD_GROUP, order=len(groups), items=wildcards)
        )
    return groups


class Projects:

    def __init__(self, path: Path | None = None, *, autosave: bool = True) -> None:
        self.path = Path(path) if path is not None else config.PROJECTS_FILE
        self.groups: list[ProjectGroup] = []
        self._dirty = False
        self._autosave = autosave
        if not self.load():
            self.groups = default_groups()
            self._dirty = True
            if self._autosave:
                self.save(force=True)

    def load(self) -> bool:
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return False
        if not isinstance(payload, dict):
            return False
        raw_groups = payload.get("groups")
        if not isinstance(raw_groups, list):
            return False
        groups: list[ProjectGroup] = []
        for index, raw_group in enumerate(raw_groups):
            if not isinstance(raw_group, dict):
                continue
            raw_items = raw_group.get("items")
            if not isinstance(raw_items, list):
                raw_items = []
            items: list[ProjectItem] = []
            for position, raw_item in enumerate(raw_items):
                item = ProjectItem.from_payload(raw_item, order=position)
                if item is not None:
                    items.append(item)
            groups.append(
                ProjectGroup(
                    name=str(raw_group.get("name") or f"分组 {index + 1}"),
                    order=_as_int(raw_group.get("order"), index),
                    items=items,
                )
            )
        if not groups:
            return False
        groups.sort(key=lambda group: (group.order, group.name))
        for group in groups:
            group.items.sort(key=lambda item: item.order)
        self.groups = groups
        self._dirty = False
        return True

    def save(self, *, force: bool = False) -> bool:
        if not (self._dirty or force):
            return True
        payload = {
            "version": PROJECTS_VERSION,
            "groups": [group.to_payload() for group in self.groups],
        }
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = f"{self.path}.tmp"
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False, indent=2)
            os.replace(tmp, self.path)
        except OSError:
            return False
        self._dirty = False
        return True


    def items(self, *, only_enabled: bool = False) -> list[ProjectItem]:
        result: list[ProjectItem] = []
        for group in self.groups:
            for item in group.items:
                if only_enabled and not item.enabled:
                    continue
                result.append(item)
        return result

    def hosts(self) -> list[str]:
        seen: dict[str, None] = {}
        for item in self.items(only_enabled=True):
            for host in item.hosts_domains():
                seen.setdefault(host, None)
        return list(seen)

    def patterns(self) -> list[str]:
        seen: dict[str, None] = {}
        for item in self.items(only_enabled=True):
            for pattern in item.match:
                seen.setdefault(pattern, None)
        return list(seen)

    def ports(self) -> list[int]:
        standard = {
            config.HTTPS_PORT_BASE,
            config.HTTP_PORT_BASE,
            config.GIT_PORT_BASE,
            config.SSH_PORT_BASE,
        }
        ports: dict[int, None] = {}
        for item in self.items(only_enabled=True):
            if item.port and 0 < item.port < 65536 and item.port not in standard:
                ports.setdefault(int(item.port), None)
        return list(ports)

    def port_map(self) -> dict[str, int]:
        result: dict[str, int] = {}
        for item in self.items(only_enabled=True):
            if not item.port:
                continue
            for pattern in item.match:
                result.setdefault(pattern, int(item.port))
        return result

    def domain_set(self) -> config.DomainSet:
        source: dict[str, config.DomainConfig] = {}
        for item in self.items(only_enabled=True):
            cfg = item.as_config()
            for pattern in item.match:
                source.setdefault(pattern, cfg)
        with contextlib.suppress(Exception):
            source.update(config.domain_overrides())
        return config.DomainSet(source)

    def find(self, name: str) -> ProjectItem | None:
        for item in self.items():
            if item.name == name:
                return item
        return None

    def set_enabled(self, name: str, enabled: bool) -> bool:
        item = self.find(name)
        if item is None or item.enabled == bool(enabled):
            return False
        item.enabled = bool(enabled)
        self._dirty = True
        self.save()
        return True

    def set_all_enabled(self, enabled: bool) -> None:
        changed = False
        for item in self.items():
            if item.enabled != bool(enabled):
                item.enabled = bool(enabled)
                changed = True
        if changed:
            self._dirty = True
            self.save()

    def stats(self) -> dict[str, int]:
        items = self.items()
        enabled = [item for item in items if item.enabled]
        return {
            "groups": len(self.groups),
            "items": len(items),
            "enabled": len(enabled),
            "hosts": len(self.hosts()),
        }
