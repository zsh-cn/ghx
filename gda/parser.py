from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import quote, unquote, urlsplit

OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
SHORT_REPO_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9_.-]+?)(?:\.git)?$")
INVALID_FILENAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')

@dataclass
class ParsedInput:
    kind: str
    url: str
    owner: str = ""
    repo: str = ""
    ref: str | None = None
    tag: str | None = None
    path: str | None = None
    filename: str | None = None
    original: str = ""

def _strip_prefix(text: str, prefix: str) -> str:
    return text[len(prefix):] if text.startswith(prefix) else text


def _strip_suffix(text: str, suffix: str) -> str:
    return text[:-len(suffix)] if suffix and text.endswith(suffix) else text


def sanitize_filename(name: object, fallback: str = "download.bin") -> str:
    text = str(name or "").replace("\r", " ").replace("\n", " ").strip().strip('"').strip("'")
    text = INVALID_FILENAME_CHARS.sub("_", text).strip(" .")
    if not text or text in (".", ".."):
        return fallback
    if len(text) > 180:
        stem, dot, ext = text.rpartition(".")
        if dot and len(ext) <= 12:
            text = f"{stem[:160]}.{ext}"
        else:
            text = text[:180]
    return text

def content_disposition_filename(header: str | None) -> str | None:
    if not header:
        return None
    match = re.search(r"filename\*\s*=\s*([^;]+)", header, re.IGNORECASE)
    if match:
        raw = match.group(1).strip().strip('"')
        parts = raw.split("'", 2)
        if len(parts) == 3:
            try:
                return sanitize_filename(unquote(parts[2], encoding=parts[0] or "utf-8"))
            except (LookupError, UnicodeDecodeError):
                pass
        return sanitize_filename(unquote(raw))
    match = re.search(r'filename\s*=\s*(?:"([^"]+)"|([^;\s]+))', header, re.IGNORECASE)
    if match:
        return sanitize_filename(match.group(1) or match.group(2))
    return None

def filename_from_url(url: str, default: str = "download.bin") -> str:
    try:
        path = urlsplit(url).path
    except ValueError:
        return default
    name = unquote(path.rstrip("/").rsplit("/", 1)[-1]) if path else ""
    return sanitize_filename(name, default) if name else default

def raw_url(owner: str, repo: str, ref: str, path: str) -> str:
    clean_path = "/".join(quote(seg, safe="") for seg in path.strip("/").split("/"))
    return f"https://raw.githubusercontent.com/{owner}/{repo}/{quote(ref, safe='/')}/{clean_path}"

def codeload_zip_url(owner: str, repo: str, ref: str) -> str:
    clean_ref = ref.strip()
    if clean_ref.startswith(("refs/heads/", "refs/tags/")):
        quoted = quote(clean_ref, safe="/")
    else:
        quoted = quote(clean_ref, safe="")
    return f"https://codeload.github.com/{owner}/{repo}/zip/{quoted}"

def archive_zip_url(owner: str, repo: str, ref: str) -> str:
    quoted = quote(ref.strip(), safe="/")
    return f"https://github.com/{owner}/{repo}/archive/{quoted}.zip"

def git_clone_url(owner: str, repo: str) -> str:
    return f"https://github.com/{owner}/{repo}.git"

def release_asset_url(owner: str, repo: str, tag: str, filename: str) -> str:
    return (
        f"https://github.com/{owner}/{repo}/releases/download/"
        f"{quote(tag, safe='')}/{quote(filename, safe='')}"
    )

def repo_api_url(owner: str, repo: str) -> str:
    return f"https://api.github.com/repos/{owner}/{repo}"

def is_github_related_url(url: str) -> bool:
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    return (
        host == "github.com"
        or host.endswith(".github.com")
        or host.endswith(".githubusercontent.com")
        or host == "githubusercontent.com"
        or host.endswith(".githubassets.com")
    )

def _ensure_scheme(text: str) -> str:
    value = text.strip()
    if value.startswith(("http://", "https://")):
        return value
    if value.startswith(("github.com/", "www.github.com/", "raw.githubusercontent.com/", "codeload.github.com/", "api.github.com/")):
        return "https://" + value
    return value

def parse_input(text: str, *, ref: str | None = None, kind_hint: str | None = None) -> ParsedInput:
    raw = (text or "").strip()
    if not raw:
        raise ValueError("请输入 GitHub 仓库、Release、Raw 文件或 Git 地址。")
    ref_clean = (ref or "").strip() or None

    ssh_match = re.match(r"^(?:ssh://)?git@([^:/]+)[:/](.+?)(?:\.git)?/?$", raw)
    if ssh_match:
        host, repo_path = ssh_match.group(1), ssh_match.group(2)
        bits = repo_path.strip("/").split("/")
        if host.lower() == "github.com" and len(bits) >= 2:
            owner, repo = bits[0], bits[1]
            return ParsedInput(
                kind="git",
                url=git_clone_url(owner, repo),
                owner=owner,
                repo=repo,
                ref=ref_clean,
                original=raw,
            )
        raise ValueError(f"不是有效的 GitHub SSH 仓库地址：{raw}")

    value = _ensure_scheme(raw)
    if not value.startswith(("http://", "https://")):
        short = raw.strip("/")
        repo_part, at, tag_part = short.partition("@")
        match = SHORT_REPO_RE.match(repo_part)
        if match and OWNER_RE.match(match.group(1)) and REPO_RE.match(match.group(2)):
            owner, repo = match.group(1), match.group(2)
            chosen_ref = ref_clean or (tag_part.strip() if at else "") or None
            if kind_hint == "source_zip":
                target_ref = chosen_ref or "main"
                return ParsedInput(
                    kind="source_zip",
                    url=codeload_zip_url(owner, repo, target_ref),
                    owner=owner,
                    repo=repo,
                    ref=target_ref,
                    filename=f"{repo}-{target_ref}.zip",
                    original=raw,
                )
            return ParsedInput(
                kind="git" if kind_hint == "git" else "repo",
                url=git_clone_url(owner, repo),
                owner=owner,
                repo=repo,
                ref=chosen_ref,
                tag=chosen_ref if chosen_ref and kind_hint != "git" else None,
                original=raw,
            )
        raise ValueError(
            "无法识别该输入。支持 https://github.com/owner/repo/... 链接、"
            "raw.githubusercontent.com 链接或 owner/repo 简写。"
        )

    try:
        parts = urlsplit(value)
    except ValueError as exc:
        raise ValueError(f"链接格式不正确：{exc}") from exc
    host = (parts.hostname or "").lower()
    segments = [unquote(s) for s in parts.path.strip("/").split("/") if s != ""]

    if host == "raw.githubusercontent.com":
        if len(segments) < 4:
            raise ValueError("Raw 链接应形如 /owner/repo/分支/文件路径。")
        owner, repo, ref_name = segments[0], segments[1], segments[2]
        file_path = "/".join(segments[3:])
        return ParsedInput(
            kind="raw",
            url=raw_url(owner, repo, ref_name, file_path),
            owner=owner,
            repo=repo,
            ref=ref_name,
            path=file_path,
            filename=sanitize_filename(segments[-1]),
            original=raw,
        )

    if host == "codeload.github.com":
        if len(segments) >= 4 and segments[2] in ("zip", "tar.gz"):
            owner, repo = segments[0], segments[1]
            ref_name = _strip_suffix(_strip_suffix("/".join(segments[3:]), ".zip"), ".tar.gz")
            clean_ref = _strip_prefix(_strip_prefix(ref_name, "refs/heads/"), "refs/tags/")
            return ParsedInput(
                kind="source_zip",
                url=value,
                owner=owner,
                repo=repo,
                ref=clean_ref,
                filename=f"{repo}-{clean_ref}.zip",
                original=raw,
            )
        raise ValueError("无法识别该 codeload 链接。")

    if host == "api.github.com":
        if len(segments) >= 5 and segments[0] == "repos":
            owner, repo = segments[1], segments[2]
            rest = segments[3:]
            if rest[0] == "releases":
                if len(rest) >= 3 and rest[1] == "assets":
                    return ParsedInput(
                        kind="api_asset",
                        url=value,
                        owner=owner,
                        repo=repo,
                        filename=filename_from_url(value, f"asset-{rest[2]}"),
                        original=raw,
                    )
                if len(rest) >= 3 and rest[1] == "tags":
                    tag = "/".join(rest[2:])
                    return ParsedInput(
                        kind="release_page",
                        url=f"https://github.com/{owner}/{repo}/releases/tag/{quote(tag, safe='')}",
                        owner=owner,
                        repo=repo,
                        tag=tag,
                        ref=tag,
                        original=raw,
                    )
                return ParsedInput(
                    kind="release_page",
                    url=f"https://github.com/{owner}/{repo}/releases",
                    owner=owner,
                    repo=repo,
                    original=raw,
                )
        if len(segments) >= 4 and segments[0] == "repos":
            owner, repo = segments[1], segments[2]
            return _repo_parsed(owner, repo, ref_clean, kind_hint, raw)
        raise ValueError("无法识别该 api.github.com 地址，请使用仓库网页链接。")

    if host in ("github.com", "www.github.com"):
        if len(segments) < 2:
            raise ValueError("GitHub 链接缺少 owner/repo 部分。")
        owner, repo = segments[0], segments[1]
        repo = re.sub(r"\.git$", "", repo, flags=re.IGNORECASE)
        if not OWNER_RE.match(owner) or not REPO_RE.match(repo):
            raise ValueError(f"仓库名不合法：{owner}/{repo}")
        rest = segments[2:]

        if not rest:
            return _repo_parsed(owner, repo, ref_clean, kind_hint, raw)

        if rest[0] == "releases":
            if len(rest) >= 4 and rest[1] == "download":
                tag = rest[2]
                file_name = rest[3]
                return ParsedInput(
                    kind="release_asset",
                    url=release_asset_url(owner, repo, tag, file_name),
                    owner=owner,
                    repo=repo,
                    tag=tag,
                    ref=tag,
                    filename=sanitize_filename(file_name),
                    original=raw,
                )
            if len(rest) >= 3 and rest[1] == "tag":
                tag = "/".join(rest[2:])
                return ParsedInput(
                    kind="release_page",
                    url=f"https://github.com/{owner}/{repo}/releases/tag/{quote(tag, safe='/')}",
                    owner=owner,
                    repo=repo,
                    tag=tag,
                    ref=tag,
                    original=raw,
                )
            if len(rest) >= 2 and rest[1] == "latest":
                return ParsedInput(
                    kind="release_page",
                    url=f"https://github.com/{owner}/{repo}/releases/latest",
                    owner=owner,
                    repo=repo,
                    tag="latest",
                    original=raw,
                )
            return ParsedInput(
                kind="release_page",
                url=f"https://github.com/{owner}/{repo}/releases",
                owner=owner,
                repo=repo,
                tag=ref_clean,
                original=raw,
            )

        if rest[0] in ("blob", "raw", "blame") and len(rest) >= 3:
            ref_name = rest[1]
            file_path = "/".join(rest[2:])
            return ParsedInput(
                kind="raw",
                url=raw_url(owner, repo, ref_name, file_path),
                owner=owner,
                repo=repo,
                ref=ref_name,
                path=file_path,
                filename=sanitize_filename(rest[-1]),
                original=raw,
            )

        if rest[0] == "archive" and len(rest) >= 2:
            joined = "/".join(rest[1:])
            ref_name = re.sub(r"\.(?:zip|tar\.gz)$", "", joined)
            ref_name = _strip_prefix(_strip_prefix(ref_name, "refs/heads/"), "refs/tags/")
            return ParsedInput(
                kind="source_zip",
                url=codeload_zip_url(owner, repo, ref_name),
                owner=owner,
                repo=repo,
                ref=ref_name,
                filename=f"{repo}-{ref_name}.zip",
                original=raw,
            )

        if rest[0] in ("zipball", "tarball") and len(rest) >= 2:
            ref_name = "/".join(rest[1:])
            return ParsedInput(
                kind="source_zip",
                url=codeload_zip_url(owner, repo, ref_name),
                owner=owner,
                repo=repo,
                ref=ref_name,
                filename=f"{repo}-{ref_name}.zip",
                original=raw,
            )

        if rest[0] == "tree" and len(rest) >= 2:
            branch = ref_clean or rest[1]
            return ParsedInput(
                kind="source_zip" if kind_hint == "source_zip" else "repo",
                url=codeload_zip_url(owner, repo, branch)
                if kind_hint == "source_zip"
                else git_clone_url(owner, repo),
                owner=owner,
                repo=repo,
                ref=branch,
                filename=f"{repo}-{branch}.zip" if kind_hint == "source_zip" else None,
                original=raw,
            )

        return _repo_parsed(owner, repo, ref_clean, kind_hint, raw)

    if parts.scheme in ("http", "https") and host:
        return ParsedInput(
            kind="direct",
            url=value,
            filename=filename_from_url(value),
            original=raw,
        )
    raise ValueError(f"不支持的地址：{raw}")

def _repo_parsed(
    owner: str, repo: str, ref_clean: str | None, kind_hint: str | None, raw: str
) -> ParsedInput:
    branch = ref_clean or "main"
    if kind_hint == "source_zip":
        return ParsedInput(
            kind="source_zip",
            url=codeload_zip_url(owner, repo, branch),
            owner=owner,
            repo=repo,
            ref=branch,
            filename=f"{repo}-{branch}.zip",
            original=raw,
        )
    return ParsedInput(
        kind="git" if kind_hint == "git" else "repo",
        url=git_clone_url(owner, repo),
        owner=owner,
        repo=repo,
        ref=ref_clean,
        original=raw,
    )
