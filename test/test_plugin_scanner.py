"""
test/test_plugin_scanner.py

Exercises core/plugins/scanner.py against a real filesystem, under an
isolated ENCLAVE_HOME so nothing here ever touches a real profile's data,
Downloads folder, or installed plugins. Covers the security-sensitive
paths specifically: builtin-id conflicts, manifest validation, and
zip-slip handling (including that a refused install leaves nothing behind
in plugins_dir(), not just that the escape itself is blocked).
"""
import json
import os
import zipfile

import pytest

from enclave_messenger import paths
from enclave_messenger.core.plugins import scanner


@pytest.fixture
def enclave_home(tmp_path, monkeypatch):
    """An isolated ENCLAVE_HOME with its own 'downloads' folder — the
    override paths.downloads_dir() looks for under ENCLAVE_HOME instead of
    the real user Downloads folder (see its own docstring)."""
    monkeypatch.setenv("ENCLAVE_HOME", str(tmp_path))
    (tmp_path / "downloads").mkdir()
    yield tmp_path


@pytest.fixture
def downloads(enclave_home):
    d = paths.downloads_dir()
    assert d is not None
    return d


def _write_plugin(folder, plugin_id, **manifest_extra):
    folder.mkdir()
    manifest = {
        "id": plugin_id,
        "display_name": manifest_extra.pop("display_name", plugin_id),
        "description": manifest_extra.pop("description", "a test plugin"),
        "version": manifest_extra.pop("version", "1.0.0"),
        **manifest_extra,
    }
    (folder / "manifest.json").write_text(json.dumps(manifest))
    (folder / "main.py").write_text("def setup():\n    pass\n")


def test_valid_loose_plugin_is_moved_in(downloads):
    _write_plugin(downloads / "my_cool_plugin", "my_cool_plugin", author="tester")

    result = scanner.scan()
    candidates = list(result["candidates"].values())
    assert len(candidates) == 1
    info = candidates[0]

    assert info["status"] == "moved"
    assert (paths.plugins_dir() / "my_cool_plugin" / "main.py").exists()
    assert not (downloads / "my_cool_plugin").exists()   # moved, not copied


def test_invalid_manifest_is_rejected(downloads):
    folder = downloads / "broken_plugin"
    folder.mkdir()
    (folder / "manifest.json").write_text(json.dumps({"id": "broken_plugin"}))  # missing required keys
    (folder / "main.py").write_text("pass\n")

    result = scanner.scan()
    info = next(iter(result["candidates"].values()))

    assert info["status"] == "invalid"
    assert not (paths.plugins_dir() / "broken_plugin").exists()


def test_builtin_id_conflict_is_never_overwritten(downloads):
    # "bluetooth" is a real builtin plugin id (core/plugins/builtin/bluetooth)
    # — this proves a Downloads-folder plugin can never shadow it.
    _write_plugin(downloads / "bt_impostor", "bluetooth", display_name="Fake Bluetooth")

    result = scanner.scan()
    info = next(iter(result["candidates"].values()))

    assert info["status"] == "conflict"
    assert not (paths.plugins_dir() / "bluetooth" / "main.py").exists()


def test_github_style_nested_zip_is_installed(downloads):
    with zipfile.ZipFile(downloads / "repo-main.zip", "w") as zf:
        zf.writestr("repo-main/manifest.json", json.dumps({
            "id": "zipped_plugin", "display_name": "Zipped Plugin",
            "description": "from a zip", "version": "2.0",
        }))
        zf.writestr("repo-main/main.py", "pass\n")
        zf.writestr("repo-main/README.md", "hi\n")

    result = scanner.scan()
    info = next(iter(result["candidates"].values()))

    assert info["status"] == "moved"
    assert (paths.plugins_dir() / "zipped_plugin" / "main.py").exists()


def test_zip_slip_is_refused_and_leaves_no_partial_install(downloads):
    with zipfile.ZipFile(downloads / "evil-main.zip", "w") as zf:
        zf.writestr("evil-main/manifest.json", json.dumps({
            "id": "evil_plugin", "display_name": "Evil Plugin",
            "description": "tries to escape", "version": "1.0",
        }))
        zf.writestr("evil-main/main.py", "pass\n")
        # the attack: a member path that climbs out of the extraction root
        # once the "evil-main/" prefix is stripped
        zf.writestr("evil-main/../../../../tmp/pwned_by_zip_slip.txt", "pwned\n")

    result = scanner.scan()
    info = next(iter(result["candidates"].values()))

    assert info["status"] != "moved"
    assert not os.path.exists("/tmp/pwned_by_zip_slip.txt")
    # The real regression this guards against: manifest.json/main.py must
    # not be left behind just because they were written before extraction
    # reached the unsafe member and aborted.
    assert not (paths.plugins_dir() / "evil_plugin").exists()


@pytest.mark.parametrize("url", [
    "not-a-url",
    "ftp://example.com/repo",
    "http://example.com/repo",   # plain http — not just an unrecognised scheme
])
def test_add_from_url_rejects_bad_input_before_touching_network(enclave_home, url):
    result = scanner.add_from_url(url)
    assert result["ok"] is False


def test_update_plugin_refuses_without_a_recorded_source(downloads):
    _write_plugin(downloads / "my_cool_plugin", "my_cool_plugin")
    scanner.scan()   # installs it, but with no git source recorded

    result = scanner.update_plugin("my_cool_plugin")
    assert result["ok"] is False
