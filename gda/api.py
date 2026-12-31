from __future__ import annotations

import gzip
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import quote

from . import transport

API_BASE = "https://api.github.com"


class GitHubApiError(RuntimeError):
    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


@dataclass
class ReleaseAsset:
    id: int
    name: str
    size: int
    content_type: str = ""
    browser_download_url: str = ""
    download_count: int = 0
    sha256: str | None = None
    label: str = ""

    @classmethod
    def from_api(cls, data: dict) -> "ReleaseAsset":
        digest = str(data.get("digest") or "").strip().lower()
        sha256 = digest.split(":", 1)[1] if digest.startswith("sha256:") else None
        return cls(
            id=int(data.get("id") or 0),
            name=str(data.get("name") or ""),
            size=int(data.get("size") or 0),
            content_type=str(data.get("content_type") or ""),
            browser_download_url=str(data.get("browser_download_url") or ""),
            download_count=int(data.get("download_count") or 0),
            sha256=sha256 or None,
            label=str(data.get("label") or ""),
        )


@dataclass
class Release:
    id: int
    tag_name: str
    name: str = ""
    html_url: str = ""
    draft: bool = False
    prerelease: bool = False
    published_at: str = ""
    body: str = ""
    assets: list[ReleaseAsset] = field(default_factory=list)
    zipball_url: str = ""

    @classmethod
    def from_api(cls, data: dict) -> "Release":
        return cls(
            id=int(data.get("id") or 0),
            tag_name=str(data.get("tag_name") or ""),
            name=str(data.get("name") or data.get("tag_name") or ""),
            html_url=str(data.get("html_url") or ""),
            draft=bool(data.get("draft")),
            prerelease=bool(data.get("prerelease")),
            published_at=str(data.get("published_at") or ""),
            body=str(data.get("body") or ""),
            assets=[ReleaseAsset.from_api(a) for a in (data.get("assets") or [])],
            zipball_url=str(data.get("zipball_url") or ""),
        )

    def display_title(self) -> str:
        flags = []
        if self.draft:
            flags.append("草稿")
        if self.prerelease:
            flags.append("预发布")
        suffix = f"（{'/'.join(flags)}）" if flags else ""
        date = format_date(self.published_at)
        return f"{self.tag_name}{suffix} · {date} · {len(self.assets)} 个资产"


def format_date(iso_text: str) -> str:
    if not iso_text:
        return "未知日期"
    try:
        dt = datetime.fromisoformat(iso_text.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d")
    except ValueError:
        return iso_text[:10]


class GitHubClient:
    def __init__(
        self,
        token: str = "",
        proxy: str | None = None,
        timeout: float = 15.0,
        ip_map: dict[str, str] | None = None,
        pool: transport.ConnectionPool | None = None,
    ):
        self.token = token.strip()
        self.proxy = proxy or None
        self.timeout = timeout
        self.ip_map = ip_map or {}
        self.pool = pool or transport.ConnectionPool()

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if extra:
            headers.update(extra)
        return headers

    def get_json(self, url_or_path: str) -> object:
        url = url_or_path if url_or_path.startswith("http") else f"{API_BASE}{url_or_path}"
        resp = transport.request(
            url,
            method="GET",
            headers=self._headers(),
            timeout=self.timeout,
            proxy=self.proxy,
            connect_ip=self.ip_map.get("api.github.com"),
            pool=self.pool,
        )
        try:
            raw = resp.read()
            if resp.header("Content-Encoding", "").lower() == "gzip":
                raw = gzip.decompress(raw)
        finally:
            resp.close()
        if resp.status == 403 or resp.status == 429:
            remaining = resp.header("X-RateLimit-Remaining")
            if remaining == "0" or resp.status == 429:
                raise GitHubApiError(
                    "GitHub API 未认证请求额度已用尽（每小时 60 次）。"
                    "可在设置中填写 GitHub Token 提高额度，或稍后再试。",
                    status=resp.status,
                )
            raise GitHubApiError(
                f"GitHub API 拒绝访问（HTTP {resp.status}），可能需要登录 Token 或仓库不可见。",
                status=resp.status,
            )
        if resp.status == 404:
            raise GitHubApiError("未找到该仓库或 Release（404），请检查地址是否正确。", status=404)
        if not resp.ok:
            raise GitHubApiError(f"GitHub API 请求失败：HTTP {resp.status}", status=resp.status)
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise GitHubApiError(f"GitHub API 返回了无法解析的数据：{exc}") from exc

    def repo_info(self, owner: str, repo: str) -> dict:
        data = self.get_json(f"/repos/{owner}/{repo}")
        return data if isinstance(data, dict) else {}

    def default_branch(self, owner: str, repo: str) -> str:
        info = self.repo_info(owner, repo)
        return str(info.get("default_branch") or "main")

    def list_releases(
        self, owner: str, repo: str, per_page: int = 30, max_pages: int = 3
    ) -> list[Release]:
        releases: list[Release] = []
        for page in range(1, max_pages + 1):
            data = self.get_json(f"/repos/{owner}/{repo}/releases?per_page={per_page}&page={page}")
            if not isinstance(data, list) or not data:
                break
            for item in data:
                if isinstance(item, dict):
                    releases.append(Release.from_api(item))
            if len(data) < per_page:
                break
        return releases

    def latest_release(self, owner: str, repo: str) -> Release:
        data = self.get_json(f"/repos/{owner}/{repo}/releases/latest")
        if not isinstance(data, dict):
            raise GitHubApiError("该仓库没有正式发布的 Release。")
        return Release.from_api(data)

    def release_by_tag(self, owner: str, repo: str, tag: str) -> Release:
        data = self.get_json(f"/repos/{owner}/{repo}/releases/tags/{quote(tag, safe='')}")
        if not isinstance(data, dict):
            raise GitHubApiError(f"未找到标签 {tag} 对应的 Release。")
        return Release.from_api(data)

    def list_branches(self, owner: str, repo: str, max_count: int = 100) -> list[str]:
        names: list[str] = []
        for page in range(1, 4):
            data = self.get_json(f"/repos/{owner}/{repo}/branches?per_page=100&page={page}")
            if not isinstance(data, list) or not data:
                break
            for item in data:
                if isinstance(item, dict) and item.get("name"):
                    names.append(str(item["name"]))
                    if len(names) >= max_count:
                        return names
            if len(data) < 100:
                break
        return names

    def list_tags(self, owner: str, repo: str, max_count: int = 100) -> list[str]:
        names: list[str] = []
        for page in range(1, 4):
            data = self.get_json(f"/repos/{owner}/{repo}/tags?per_page=100&page={page}")
            if not isinstance(data, list) or not data:
                break
            for item in data:
                if isinstance(item, dict) and item.get("name"):
                    names.append(str(item["name"]))
                    if len(names) >= max_count:
                        return names
            if len(data) < 100:
                break
        return names
