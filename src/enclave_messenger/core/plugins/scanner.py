"""
core/plugins/scanner.py — finds plugin candidates sitting around OUTSIDE
plugins_dir() (a freshly downloaded .zip in ~/Downloads, a file uploaded
through the web UI or TUI) and brings them in.

This is NOT the loader. PluginManager.discover() in manager.py is still the
only thing that ever executes plugin code, and a plugin found here is still
untrusted until the user explicitly trusts it there (/api/plugins/<id>/trust)
— moving a folder into plugins_dir() does not run anything.

What this module does, in order:
  1. Look in a small set of locations (paths.downloads_dir(),
     paths.plugin_incoming_dir()) for a manifest.json + main.py pair, as
     either a loose folder or a .zip someone downloaded.
  2. Parse just enough of the manifest (name, version, author,
     description, permissions, icon) to show a card in the UI, WITHOUT
     importing any Python. main.py's bytes are hashed, never executed,
     never even decoded.
  3. Write progress to a JSON cache file as it goes (paths.plugin_scan_
     cache_file()), so the UI can poll status() while a scan is still
     running on a background thread.
  4. Move (not copy) anything valid and non-conflicting into
     plugins_dir()/<id>/, where PluginManager.discover() will pick it up
     on the caller's next call to it.

Safety notes:
  - Zip extraction is guarded against zip-slip (a member path that
    escapes the destination via ".." or an absolute path) and zip bombs
    (a cap on member count and total uncompressed size).
  - An id that collides with a builtin plugin (core/plugins/builtin/*)
    is reported as a conflict and never moved or overwritten.
  - Scanning Downloads is capped per-call so a huge, unrelated Downloads
    folder can't turn "open the plugin tab" into a slow directory walk.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from enclave_messenger import paths
from enclave_messenger.core.plugins.manager import BUILTIN_DIR

# Sidecar file written INTO an installed plugin's own folder, recording
# where it came from so :plugins-update / "update" in the UI knows how to
# re-fetch it. Starts with "." so _scan_root() (which skips dotfiles)
# never mistakes it for a plugin candidate if it ever ended up somewhere
# scanned. Never read as, or confused with, the plugin's own manifest.json.
_INSTALL_SIDECAR = ".enclave_install.json"

_GIT_URL_RE = re.compile(r'^https://[A-Za-z0-9.-]+/.+')
_DOWNLOAD_CHUNK = 65536
_MAX_DOWNLOAD_BYTES = 25 * 1024 * 1024   # same ceiling as a local zip candidate
_FETCH_TIMEOUT = 20   # seconds — a plugin repo is small; don't hang the UI on a slow host

REQUIRED_MANIFEST_KEYS = {"id", "display_name", "description", "version"}

_MAX_SCAN_ENTRIES = 500                      # per root, per scan
_MAX_ZIP_MEMBERS = 500
_MAX_ZIP_UNCOMPRESSED_BYTES = 25 * 1024 * 1024    # 25 MB
_MAX_LOGO_BYTES = 256 * 1024

_LOGO_MIME = {
    ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
    ".svg": "image/svg+xml", ".gif": "image/gif", ".webp": "image/webp",
}

_lock = threading.Lock()
_state = {"scanning": False, "started": None, "finished": None, "candidates": {}}


# ---------------------------------------------------------------------------
# Cache file (what the UI polls)
# ---------------------------------------------------------------------------

def _save():
    path = paths.plugin_scan_cache_file()
    paths.make_private_dir(path.parent)
    tmp = path.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(_state, f, indent=2)
    os.replace(tmp, path)   # atomic: the UI's poll never reads a half-written file


def status() -> dict:
    """Current scan progress/results, read fresh from disk so it reflects
    a scan running on another thread (or even another process)."""
    path = paths.plugin_scan_cache_file()
    if not path.exists():
        return {"scanning": False, "started": None, "finished": None, "candidates": {}}
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return {"scanning": False, "started": None, "finished": None, "candidates": {}}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _key_for(source_path: str) -> str:
    return hashlib.sha256(source_path.encode("utf-8")).hexdigest()[:16]


def _builtin_ids() -> set:
    try:
        return {e.name for e in os.scandir(BUILTIN_DIR)
                if e.is_dir() and not e.name.startswith((".", "__"))}
    except OSError:
        return set()


def _already_installed(plugin_id: str):
    manifest_path = paths.plugins_dir() / plugin_id / "manifest.json"
    if not manifest_path.exists():
        return False, None
    try:
        with open(manifest_path, "r", encoding="utf-8") as f:
            return True, (json.load(f) or {}).get("version")
    except (OSError, json.JSONDecodeError):
        return True, None


def _parse_manifest_bytes(raw: bytes):
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(manifest, dict) or REQUIRED_MANIFEST_KEYS - manifest.keys():
        return None
    return manifest


def _logo_data_uri_from_folder(folder: Path, icon_name: str):
    ext = Path(icon_name).suffix.lower()
    if ext not in _LOGO_MIME:
        return None
    p = folder / icon_name
    try:
        if not p.is_file() or p.stat().st_size > _MAX_LOGO_BYTES:
            return None
        raw = p.read_bytes()
    except OSError:
        return None
    return f"data:{_LOGO_MIME[ext]};base64,{base64.b64encode(raw).decode('ascii')}"


def _logo_data_uri_from_zip(zf: zipfile.ZipFile, member_name: str):
    ext = Path(member_name).suffix.lower()
    if ext not in _LOGO_MIME:
        return None
    try:
        info = zf.getinfo(member_name)
        if info.file_size > _MAX_LOGO_BYTES:
            return None
        raw = zf.read(info)
    except (KeyError, OSError):
        return None
    return f"data:{_LOGO_MIME[ext]};base64,{base64.b64encode(raw).decode('ascii')}"


def _error_info(source_path: str, source_kind: str, message: str) -> dict:
    return {
        "id": None, "display_name": Path(source_path).name, "description": "",
        "version": "", "author": "", "permissions": [], "logo": None,
        "sha256": None, "source_path": source_path, "source_kind": source_kind,
        "_zip_prefix": "", "builtin_conflict": False,
        "already_installed": False, "installed_version": None, "update_available": False,
        "status": "invalid", "error": message,
        "discovered_at": datetime.now(timezone.utc).isoformat(),
    }


def _build_info(manifest: dict, sha256: str, logo, source_path: str,
                source_kind: str, zip_prefix: str = "") -> dict:
    plugin_id = manifest["id"]
    already, installed_version = _already_installed(plugin_id)
    conflict = plugin_id in _builtin_ids()
    status_str = "conflict" if conflict else ("already_installed" if already else "found")
    return {
        "id": plugin_id,
        "display_name": manifest.get("display_name", plugin_id),
        "description": manifest.get("description", ""),
        "version": manifest.get("version", ""),
        "author": manifest.get("author", "Unknown"),
        "permissions": manifest.get("permissions", []),
        "logo": logo,
        "sha256": sha256,
        "source_path": source_path,
        "source_kind": source_kind,
        "_zip_prefix": zip_prefix,
        "builtin_conflict": conflict,
        "already_installed": already,
        "installed_version": installed_version,
        "update_available": bool(already and installed_version
                                  and installed_version != manifest.get("version")),
        "status": status_str,
        "error": "reserved by a builtin plugin of the same id" if conflict else None,
        "discovered_at": datetime.now(timezone.utc).isoformat(),
    }


# ---------------------------------------------------------------------------
# Finding candidates
# ---------------------------------------------------------------------------

def _candidate_from_folder(folder: Path):
    manifest_path = folder / "manifest.json"
    main_path = folder / "main.py"
    if not manifest_path.is_file() or not main_path.is_file():
        return None
    try:
        manifest = _parse_manifest_bytes(manifest_path.read_bytes())
        main_bytes = main_path.read_bytes()
    except OSError as e:
        return _error_info(str(folder), "folder", f"could not read plugin files: {e}")
    if manifest is None:
        return _error_info(str(folder), "folder", "invalid or incomplete manifest.json "
                            f"(needs: {sorted(REQUIRED_MANIFEST_KEYS)})")

    sha256 = hashlib.sha256(main_bytes).hexdigest()
    icon_name = manifest.get("icon")
    logo = _logo_data_uri_from_folder(folder, icon_name) if isinstance(icon_name, str) and icon_name else None
    return _build_info(manifest, sha256, logo, str(folder), "folder")


def _candidate_from_zip(zip_path: Path):
    try:
        zf = zipfile.ZipFile(zip_path)
    except (zipfile.BadZipFile, OSError):
        return None  # not a zip we can read at all — silently skip, not every .zip is a plugin

    with zf:
        names = zf.namelist()
        if len(names) > _MAX_ZIP_MEMBERS:
            return _error_info(str(zip_path), "zip", f"zip has too many files ({len(names)})")
        total = sum(i.file_size for i in zf.infolist())
        if total > _MAX_ZIP_UNCOMPRESSED_BYTES:
            return _error_info(str(zip_path), "zip", "zip is too large uncompressed")

        # manifest.json either at the zip root, or one folder down — GitHub's
        # "Download ZIP" wraps everything in a single <repo>-<branch>/ folder.
        manifest_name = None
        for n in sorted((x for x in names if x.endswith("manifest.json") and x.count("/") <= 1),
                        key=lambda s: s.count("/")):
            prefix = n[: -len("manifest.json")]
            if prefix + "main.py" in names:
                manifest_name = n
                break
        if manifest_name is None:
            return None  # no manifest+main.py pair here — not a plugin zip, skip quietly

        prefix = manifest_name[: -len("manifest.json")]
        try:
            manifest = _parse_manifest_bytes(zf.read(manifest_name))
        except (KeyError, OSError) as e:
            return _error_info(str(zip_path), "zip", f"could not read manifest.json: {e}")
        if manifest is None:
            return _error_info(str(zip_path), "zip", "invalid or incomplete manifest.json "
                                f"(needs: {sorted(REQUIRED_MANIFEST_KEYS)})")

        sha256 = hashlib.sha256(zf.read(prefix + "main.py")).hexdigest()
        icon_name = manifest.get("icon")
        logo = (_logo_data_uri_from_zip(zf, prefix + icon_name)
                if isinstance(icon_name, str) and icon_name else None)
        return _build_info(manifest, sha256, logo, str(zip_path), "zip", zip_prefix=prefix)


def _scan_root(root: Path) -> list:
    found = []
    if not root.is_dir():
        return found
    try:
        entries = list(os.scandir(root))
    except OSError:
        return found
    for entry in entries[:_MAX_SCAN_ENTRIES]:
        if entry.name.startswith(".") or entry.name.startswith("__"):
            continue
        try:
            if entry.is_dir(follow_symlinks=False):
                info = _candidate_from_folder(Path(entry.path))
            elif entry.name.lower().endswith(".zip"):
                info = _candidate_from_zip(Path(entry.path))
            else:
                continue
        except OSError:
            continue
        if info:
            found.append(info)
    return found


# ---------------------------------------------------------------------------
# Installing (moving) a found candidate
# ---------------------------------------------------------------------------

def _extract_zip_subtree(zip_path: Path, prefix: str, dest: Path):
    """Extract only members under `prefix`, refusing any member whose
    resolved path would land outside `dest` (zip-slip)."""
    dest = dest.resolve()
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.infolist():
            if not member.filename.startswith(prefix):
                continue
            rel = member.filename[len(prefix):]
            if not rel:
                continue
            target = (dest / rel).resolve()
            if target != dest and dest not in target.parents:
                raise OSError(f"refusing unsafe zip member path: {member.filename!r}")
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)


def _install(info: dict) -> dict:
    dest = paths.plugins_dir() / info["id"]
    if dest.exists():
        info["status"] = "already_installed"
        return info
    paths.make_private_dir(paths.plugins_dir())
    try:
        if info["source_kind"] == "folder":
            shutil.move(info["source_path"], dest)
        else:
            _extract_zip_subtree(Path(info["source_path"]), info["_zip_prefix"], dest)
            os.remove(info["source_path"])
    except (OSError, shutil.Error) as e:
        shutil.rmtree(dest, ignore_errors=True)
        info["status"] = "install_failed"
        info["error"] = str(e)
        return info
    info["status"] = "moved"
    info["source_path"] = str(dest)
    info["already_installed"] = True
    return info


# ---------------------------------------------------------------------------
# Installing from a git repository URL (internet required)
# ---------------------------------------------------------------------------
# Same validation and trust model as a local candidate — the manifest is
# only ever parsed as JSON, main.py is hashed but never executed or even
# decoded, and the result still needs an explicit /trust (or the TUI's
# "type trust to confirm") before it runs. A github.com URL is fetched as
# a plain HTTPS zip download (codeload.github.com) — no git needed.
# Anything else falls back to `git clone --depth 1`, if git is installed.

def _is_github_url(parts) -> bool:
    return parts.netloc.lower() in ("github.com", "www.github.com")


def _github_owner_repo(parts):
    segments = [s for s in parts.path.split("/") if s]
    if len(segments) < 2:
        return None
    owner, repo = segments[0], segments[1]
    if repo.endswith(".git"):
        repo = repo[:-4]
    return owner, repo


def _github_default_branch(owner: str, repo: str) -> str:
    req = urllib.request.Request(f"https://api.github.com/repos/{owner}/{repo}",
                                  headers={"User-Agent": "enclave-messenger-plugin-installer"})
    with urllib.request.urlopen(req, timeout=_FETCH_TIMEOUT) as resp:
        data = json.loads(resp.read(1 << 20))
    branch = data.get("default_branch")
    if not isinstance(branch, str) or not branch:
        raise ValueError("could not determine the repository's default branch")
    return branch


def _download_to_file(url: str, dest: Path) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "enclave-messenger-plugin-installer"})
    with urllib.request.urlopen(req, timeout=_FETCH_TIMEOUT) as resp:
        total = 0
        with open(dest, "wb") as f:
            while True:
                chunk = resp.read(_DOWNLOAD_CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_DOWNLOAD_BYTES:
                    raise ValueError("download exceeds the 25 MB limit for a plugin")
                f.write(chunk)


def _write_install_sidecar(plugin_dir: Path, source: dict) -> None:
    try:
        with open(plugin_dir / _INSTALL_SIDECAR, "w", encoding="utf-8") as f:
            json.dump(source, f, indent=2)
    except OSError:
        pass   # no sidecar just means "no known update source" later — not fatal


def _read_install_sidecar(plugin_dir: Path):
    try:
        with open(plugin_dir / _INSTALL_SIDECAR, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def add_from_url(url: str, ref: str = None) -> dict:
    """Fetch and install a plugin from a git repository URL. Requires
    internet access. Returns {"ok": True, "plugin": info} or
    {"ok": False, "error": "..."}."""
    url = (url or "").strip()
    if not _GIT_URL_RE.match(url):
        return {"ok": False, "error": "expected an https:// git repository URL"}
    parts = urlsplit(url)
    if parts.scheme != "https":
        return {"ok": False, "error": "only https:// URLs are accepted"}

    tmp_root = Path(tempfile.mkdtemp(prefix="enclave-plugin-fetch-"))
    try:
        if _is_github_url(parts):
            owner_repo = _github_owner_repo(parts)
            if not owner_repo:
                return {"ok": False, "error": "that doesn't look like a github.com/<owner>/<repo> URL"}
            owner, repo = owner_repo
            try:
                branch = ref or _github_default_branch(owner, repo)
                zip_path = tmp_root / "download.zip"
                _download_to_file(f"https://codeload.github.com/{owner}/{repo}/zip/refs/heads/{branch}", zip_path)
            except (urllib.error.URLError, urllib.error.HTTPError, ValueError, OSError) as e:
                return {"ok": False, "error": f"could not download from GitHub: {e}"}
            info = _candidate_from_zip(zip_path)
            source = {"type": "git", "url": f"https://github.com/{owner}/{repo}", "ref": branch}
        else:
            git_bin = shutil.which("git")
            if not git_bin:
                return {"ok": False, "error": "git is not installed, and this isn't a github.com "
                                              "URL — install git, or use a github.com link instead"}
            clone_dir = tmp_root / "clone"
            cmd = [git_bin, "clone", "--depth", "1"] + (["--branch", ref] if ref else []) + [url, str(clone_dir)]
            try:
                subprocess.run(cmd, check=True, capture_output=True, timeout=120)
            except subprocess.CalledProcessError as e:
                detail = (e.stderr or b"").decode("utf-8", "replace")[:300]
                return {"ok": False, "error": f"git clone failed: {detail or e}"}
            except subprocess.TimeoutExpired:
                return {"ok": False, "error": "git clone timed out"}
            info = _candidate_from_folder(clone_dir)
            source = {"type": "git", "url": url, "ref": ref or "HEAD"}

        if info is None:
            return {"ok": False, "error": "no manifest.json + main.py found there (checked the "
                                          "repo root and one folder down)"}
        if info["status"] == "invalid":
            return {"ok": False, "error": info.get("error") or "invalid plugin"}
        if info["status"] == "conflict":
            return {"ok": False, "error": "a built-in plugin already uses this id"}
        if info["already_installed"] and not info["update_available"]:
            return {"ok": False, "error": f"{info['id']} is already installed at this version"}

        info = _install(info)
        if info["status"] != "moved":
            return {"ok": False, "error": info.get("error") or "could not install the plugin"}

        source["installed_at"] = datetime.now(timezone.utc).isoformat()
        _write_install_sidecar(Path(info["source_path"]), source)
        return {"ok": True, "plugin": info}
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


def check_update(plugin_id: str) -> dict:
    """Cheap version check for a git-installed plugin: fetches only
    manifest.json (never the whole repo) and compares its version against
    what's installed. For a github.com source this is one small HTTPS GET
    to raw.githubusercontent.com. A non-github git host has no equivalent
    "just the one file" fetch without cloning, so this reports
    update_available as None there rather than guessing — update_plugin()
    is still the way to actually find out for those.

    Returns {"ok": True, "update_available": bool | None, "latest_version":
    str | None, "installed_version": str} or {"ok": False, "error": "..."}.
    """
    plugin_dir = paths.plugins_dir() / plugin_id
    source = _read_install_sidecar(plugin_dir)
    if not source or source.get("type") != "git":
        return {"ok": False, "error": "no known update source for this plugin "
                                      "(only plugins installed from a git URL can be checked)"}

    try:
        installed_version = json.loads((plugin_dir / "manifest.json").read_text(encoding="utf-8")).get("version", "")
    except (OSError, json.JSONDecodeError):
        installed_version = ""

    url, ref = source.get("url", ""), source.get("ref")
    parts = urlsplit(url)

    if not _is_github_url(parts):
        return {"ok": True, "update_available": None, "latest_version": None,
                "installed_version": installed_version,
                "note": "non-GitHub sources can't be checked without a full fetch — use update instead"}

    owner_repo = _github_owner_repo(parts)
    if not owner_repo:
        return {"ok": False, "error": "stored update source is not a usable github.com URL"}
    owner, repo = owner_repo
    try:
        branch = ref or _github_default_branch(owner, repo)
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/manifest.json"
        req = urllib.request.Request(raw_url, headers={"User-Agent": "enclave-messenger-plugin-installer"})
        with urllib.request.urlopen(req, timeout=_FETCH_TIMEOUT) as resp:
            manifest = json.loads(resp.read(1 << 20))
    except (urllib.error.URLError, urllib.error.HTTPError, ValueError, OSError) as e:
        return {"ok": False, "error": f"could not check for updates: {e}"}

    latest_version = manifest.get("version", "")
    return {
        "ok": True,
        "update_available": bool(latest_version) and latest_version != installed_version,
        "latest_version": latest_version,
        "installed_version": installed_version,
    }


def update_plugin(plugin_id: str) -> dict:
    """Re-fetch an installed plugin from the source recorded at install
    time (see add_from_url) and replace it in place. A plugin's trust is
    pinned to main.py's sha256 (see manager.py), so a changed main.py
    automatically reverts to untrusted — same as editing the file by hand."""
    plugin_dir = paths.plugins_dir() / plugin_id
    source = _read_install_sidecar(plugin_dir)
    if not source or source.get("type") != "git":
        return {"ok": False, "error": "no known update source for this plugin (only plugins "
                                      "installed from a git URL can auto-update)"}

    tmp_root = Path(tempfile.mkdtemp(prefix="enclave-plugin-update-"))
    try:
        url, ref = source.get("url", ""), source.get("ref")
        parts = urlsplit(url)
        new_folder = tmp_root / "new"
        if _is_github_url(parts):
            owner_repo = _github_owner_repo(parts)
            if not owner_repo:
                return {"ok": False, "error": "stored update source is not a usable github.com URL"}
            owner, repo = owner_repo
            try:
                branch = ref or _github_default_branch(owner, repo)
                zip_path = tmp_root / "download.zip"
                _download_to_file(f"https://codeload.github.com/{owner}/{repo}/zip/refs/heads/{branch}", zip_path)
                names = zipfile.ZipFile(zip_path).namelist()
                tops = sorted({n.split("/")[0] + "/" for n in names if "/" in n})
                _extract_zip_subtree(zip_path, tops[0] if tops else "", new_folder)
            except (urllib.error.URLError, urllib.error.HTTPError, ValueError, OSError,
                    zipfile.BadZipFile, IndexError) as e:
                return {"ok": False, "error": f"could not fetch update: {e}"}
        else:
            git_bin = shutil.which("git")
            if not git_bin:
                return {"ok": False, "error": "git is not installed — cannot refetch this plugin"}
            cmd = [git_bin, "clone", "--depth", "1"]
            if ref and ref != "HEAD":
                cmd += ["--branch", ref]
            cmd += [url, str(new_folder)]
            try:
                subprocess.run(cmd, check=True, capture_output=True, timeout=120)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
                return {"ok": False, "error": f"git clone failed: {e}"}

        info = _candidate_from_folder(new_folder)
        if info is None or info.get("status") == "invalid":
            return {"ok": False, "error": (info or {}).get("error", "update is not a valid plugin")}
        if info["id"] != plugin_id:
            return {"ok": False, "error": f"the source now reports id {info['id']!r} — refusing to "
                                          f"overwrite {plugin_id!r}; remove and re-add it instead"}

        backup = tmp_root / "old"
        try:
            shutil.move(str(plugin_dir), backup)
            shutil.move(str(new_folder), plugin_dir)
        except (OSError, shutil.Error) as e:
            if backup.exists() and not plugin_dir.exists():
                shutil.move(str(backup), plugin_dir)   # best-effort rollback
            return {"ok": False, "error": f"could not replace the plugin's files: {e}"}

        source["installed_at"] = datetime.now(timezone.utc).isoformat()
        _write_install_sidecar(plugin_dir, source)
        return {"ok": True, "version": info.get("version")}
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


# ---------------------------------------------------------------------------
# Public entry points
# ---------------------------------------------------------------------------

def scan(auto_install: bool = True) -> dict:
    """Run one scan pass over Downloads + the upload staging dir, updating
    the cache file as results come in. Safe to call from a background
    thread; status() can be polled from any other thread/request meanwhile."""
    with _lock:
        if _state["scanning"]:
            return status()
        _state["scanning"] = True
        _state["started"] = datetime.now(timezone.utc).isoformat()
        _state["finished"] = None
        _state["candidates"] = {}
        _save()

    roots = [p for p in (paths.downloads_dir(), paths.plugin_incoming_dir()) if p]
    try:
        for root in roots:
            for info in _scan_root(root):
                if auto_install and info["status"] == "found":
                    info = _install(info)
                _state["candidates"][_key_for(info["source_path"])] = info
                _save()
    finally:
        _state["scanning"] = False
        _state["finished"] = datetime.now(timezone.utc).isoformat()
        _save()
    return status()


def scan_async(auto_install: bool = True) -> bool:
    """Kick off scan() on a background thread. Returns False (and starts
    nothing) if a scan is already running — callers should just poll
    status() instead of starting a second one."""
    with _lock:
        if _state["scanning"]:
            return False
    threading.Thread(target=scan, kwargs={"auto_install": auto_install}, daemon=True).start()
    return True
