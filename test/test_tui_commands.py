"""
test/test_tui_commands.py

Pure-function tests for tui.py's command parser and formatting helpers —
no curses screen needed, by the module's own design (see its docstring:
"AppState above has none of that, by design"). Covers every plugin/
self-check command added on top of the original command set, plus the
two prefix-collision hazards tui.py's own module docstring calls out
explicitly ("new-profile" vs "new ", and the newer "plugins-add-url" vs
"plugins-add ").
"""
import pytest

from enclave_messenger.tui import parse_command, truncate, fmt_time


@pytest.mark.parametrize("cmd,expected", [
    ("plugins",            ("plugins", None)),
    ("plugins-scan",       ("plugins_scan", None)),
    ("plugins-add /tmp/x", ("plugins_add", "/tmp/x")),
    ("plugins-add-url https://github.com/a/b main",
                           ("plugins_add_url", "https://github.com/a/b main")),
    ("plugins-update abc", ("plugins_update", "abc")),
    ("trust abc123",       ("plugin_trust", "abc123")),
    ("untrust abc123",     ("plugin_untrust", "abc123")),
    ("selfcheck",          ("selfcheck", None)),
    # ordering hazards the module's own docstring calls out explicitly
    ("new-profile foo",    ("new_profile", "foo")),
    ("new some-address",   ("new_chat", "some-address")),
])
def test_parse_command(cmd, expected):
    assert parse_command(cmd) == expected


def test_plugins_add_url_is_not_swallowed_by_plugins_add_prefix():
    action, _ = parse_command("plugins-add-url https://x")
    assert action == "plugins_add_url"


def test_unknown_command_falls_through_cleanly():
    action, _ = parse_command("blahblah")
    assert action == "unknown"


def test_truncate_adds_ellipsis_when_too_long():
    assert truncate("hello world", 7) == "hello …"


def test_truncate_leaves_short_strings_alone():
    assert truncate("hi", 10) == "hi"


def test_fmt_time_tolerates_garbage_input():
    assert fmt_time("not-a-date") == "--:--"


def test_fmt_time_tolerates_empty_input():
    assert fmt_time("") == "--:--"
