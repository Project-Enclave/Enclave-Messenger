#!/usr/bin/env python3
"""
tui.py — Enclave Messenger terminal UI.

Vim-style modal curses interface. Imports main.py directly, the same
pattern web.py uses — no HTTP, no separate process, same coordinator API,
same profile model (one active profile per process; run separate
processes for separate simultaneous profiles — see core/profiles.py and
launch-two-instances.sh).

    python tui.py
    python tui.py --profile alice
    python tui.py --profile alice --passphrase secret   # skips the
                                                          # passphrase
                                                          # prompt — lands
                                                          # in shell
                                                          # history, so
                                                          # prefer the
                                                          # interactive
                                                          # prompt

Keys — NORMAL mode:
    j / k / Down / Up    move selection
    Enter                 open selected chat  (peers view: start/open a
                           chat with the selected peer)
    Tab                    switch focus between the list pane and the
                            message pane (Tab moves j/k to scroll messages)
    i                       enter INSERT mode to compose (opens a chat first
                             if none is open — actually requires one open)
    p                       switch to peers view
    c                       switch to chats view
    r                       refresh now
    :                       command mode
    q                       quit

INSERT mode:
    type your message, Enter to send, Esc to cancel (discards the draft)

Command mode (:):
    :q  :quit               quit
    :refresh                  refresh chats/peers/messages now
    :peers                     peers view
    :chats                      chats view
    :new <address>                start/open a chat — accepts a node id,
                                   phone number, bluetooth MAC, or a raw
                                   ip:port (same classification web.py's
                                   "+ new chat" modal uses, see main.py's
                                   classify_address())
    :profiles                      list profiles on this device
    :new-profile <name>              create a profile: prompts for a
                                      passphrase, creates its identity, and
                                      starts its web UI in the background
    :settings                          view/edit this profile's settings
    :plugins                            browse installed plugins (t trust,
                                         e enable/disable, u untrust, s scan)
    :plugins-scan                        check Downloads/uploads for new
                                          plugins right now
    :plugins-add <path>                   stage a local file or folder as
                                           a plugin candidate for the scanner
    :plugins-add-url <url> [ref]           install a plugin straight from a
                                            git repo URL (internet required)
    :plugins-update <id-prefix>             re-fetch a git-installed plugin
    :plugins-check <id-prefix>               cheap version check — fetches
                                              only the manifest, not a
                                              full re-download
    :plugins-remove <id-prefix>               permanently delete a plugin's
                                               files (builtins refused)
    :plugins-override <id-prefix> on|off        stop (or resume) the
                                                 watchdog auto-disabling
                                                 this plugin — see :plugins
    :plugins-configure <id-prefix>                edit a plugin's settings
                                                   (also: g inside :plugins)
    :selfcheck                            what the startup self-check found
                                           (same thing shown in :settings)
    :help  :?                           key reference

Press ? in normal mode for the same help screen.
"""

import argparse
import curses
import getpass
import logging
import os
import shutil
import subprocess
import sys
import textwrap
import time

from enclave_messenger import main as app_core
from enclave_messenger import paths
from enclave_messenger.spawn import spawn_web_profile
from enclave_messenger.core import profiles as _profiles
from enclave_messenger.core.plugins import scanner as plugin_scanner

REFRESH_INTERVAL = 2.0  # seconds between background polls for new messages/peers


def _silence_console_logging():
    """
    core/storage/log_store.py attaches a console StreamHandler (WARNING+)
    to the root logger. That's correct for main.py/web.py — stderr output
    there is harmless. It is NOT harmless here: curses owns the whole
    terminal, so anything else writing to stdout/stderr corrupts the
    display outright.

    This was a real reported bug, not a hypothetical: a single failed
    send printed "[transport] send failed to ... Connection refused"
    straight into the middle of the chat input line. Mute the console
    handler only — the file handler stays, so logs are still on disk for
    debugging.
    """
    for h in logging.getLogger().handlers:
        if isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler):
            h.setLevel(logging.CRITICAL + 1)


# Editable settings, rendered by the :settings screen. "kind" drives how
# Enter behaves: text prompts for a value, bool toggles immediately.
SETTINGS_FIELDS = [
    {"key": "username",      "label": "display name",             "kind": "text"},
    {"key": "network_bind",  "label": "LAN mode (lan / host)",    "kind": "text"},
    {"key": "dht_enabled",   "label": "DHT (internet discovery)", "kind": "bool"},
    {"key": "dht_bootstrap", "label": "DHT bootstrap nodes",      "kind": "list"},
    {"key": "dht_public_ip", "label": "DHT public IP override",   "kind": "text"},
    {"key": "_self_check",   "label": "self-check",               "kind": "diagnostic"},
]

HELP_TEXT = [
    "NORMAL mode",
    "  j / k / Down / Up    move selection",
    "  Enter                 open chat  (peers view: start a chat)",
    "  Tab                   switch focus: list <-> messages",
    "  i                     compose a message (needs an open chat)",
    "  p / c                 peers view / chats view",
    "  r                     refresh now",
    "  ?                     this help",
    "  :                     command mode",
    "  q                     quit",
    "",
    "INSERT mode",
    "  type, Enter sends, Esc cancels (discards the draft)",
    "",
    "COMMAND mode  (:)",
    "  :q  :quit             quit",
    "  :refresh              refresh chats/peers/messages now",
    "  :peers  :chats        switch views",
    "  :new <address>        start/open a chat. accepts a node id, a",
    "                        phone number, a bluetooth MAC, or ip:port",
    "  :profiles             list every profile on this device",
    "  :new-profile <name>   create another profile — prompts for a",
    "                        passphrase, creates its identity, and starts",
    "                        its web UI in the background",
    "  :settings             view and edit this profile's settings",
    "  :requests             pending contact requests (a: accept, r: reject)",
    "  :accept <id-prefix>   accept a pending contact request",
    "  :reject <id-prefix>   reject/block a pending contact request",
    "  :relay                show store-and-forward relay status",
    "  :relay on|off         hold messages for offline peers on this device",
    "  :nick <id-prefix> <name>   set a local nickname for a contact",
    "  :status <text>        set your status message (shown to peers)",
    "  :bio <text>           set your bio (shown to peers)",
    "  :plugins              browse plugins (t trust  e enable/disable",
    "                        u untrust  s scan — same keys inside the list)",
    "  :plugins-scan         check Downloads/uploads for new plugins now",
    "  :plugins-add <path>   stage a local file/folder as a plugin candidate",
    "  :plugins-add-url <url> [ref]  install from a git repo URL (needs internet)",
    "  :plugins-update <id-prefix>   re-fetch a git-installed plugin's latest code",
    "  :plugins-check <id-prefix>    cheap check — manifest only, no full re-download",
    "  :plugins-remove <id-prefix>   permanently delete a plugin's files",
    "  :plugins-override <id-prefix> on|off   stop/resume auto-disable for it",
    "  :plugins-configure <id-prefix>  edit a plugin's settings",
    "  :trust <id-prefix>    trust an untrusted plugin — runs its code",
    "  :untrust <id-prefix>  revoke trust from a plugin",
    "  :selfcheck            what the startup self-check found (also in :settings)",
    "  :help  :?             this help",
    "",
    "press any key to close",
]


# ---------------------------------------------------------------------------
# Pure formatting helpers — no curses, no I/O, unit-testable directly.
# ---------------------------------------------------------------------------

def fmt_time(ts) -> str:
    """ISO timestamp -> 'HH:MM', tolerant of anything unparseable."""
    if not ts:
        return "--:--"
    try:
        from datetime import datetime
        s = ts.replace("Z", "+00:00") if isinstance(ts, str) else ts
        return datetime.fromisoformat(s).strftime("%H:%M")
    except Exception:
        return "--:--"


def truncate(s: str, width: int) -> str:
    if width <= 0:
        return ""
    s = s or ""
    if len(s) <= width:
        return s
    if width <= 1:
        return s[:width]
    return s[: width - 1] + "…"


def chat_list_label(chat: dict, peer_meta: dict | None) -> str:
    """What to show in the chat-list row for a {"id":.., "count":..} entry."""
    cid = chat.get("id", "")
    name = (peer_meta or {}).get("username") or cid
    count = chat.get("count", 0)
    return f"{name}  ({count})"


def peer_list_label(peer: dict) -> str:
    name = peer.get("username") or peer.get("user_id", "?")
    uid = peer.get("user_id", "")
    short = uid[:10] + "…" if len(uid) > 10 else uid
    return f"{name}  [{short}]"


def message_display_line(m: dict) -> tuple[str, str]:
    """
    Returns (prefix_label, text) for one message. prefix_label is empty
    for our own messages (right-aligned convention handled by the caller),
    otherwise the resolved author name.
    """
    me = m.get("sender") == "me"
    label = "" if me else (m.get("author") or m.get("sender") or "?")
    text = m.get("text", "")
    return label, text


# ---------------------------------------------------------------------------
# AppState — all UI state and pure transition logic, no curses calls here.
# This is the part covered directly by tests (see test_security_fixes.py).
# ---------------------------------------------------------------------------

class AppState:
    def __init__(self):
        self.view = "chats"            # "chats" | "peers"
        self.mode = "normal"           # "normal" | "insert" | "command"
        self.focus = "list"            # "list" | "messages"
        self.chats: list = []
        self.peers: list = []
        self.selected_idx = 0
        self.current_chat_id = None
        self.messages: list = []
        self.message_scroll = 0
        self.compose_buffer = ""
        self.command_buffer = ""
        self.status = ""
        self.passphrase = ""
        self.running = True

        # Full-screen overlays: None | "help" | "profiles" | "settings" |
        # "requests". These take over both drawing and key handling while
        # open, so the underlying chat/peer navigation state is left
        # completely alone and is exactly as it was when the overlay closes.
        self.overlay = None
        self.overlay_idx = 0
        self.overlay_return = None   # overlay to reopen when the current one closes
        self.profiles: list = []
        self.settings_values: dict = {}
        self.contact_requests: list = []
        self.plugins: list = []
        self.plugin_config_id: str | None = None
        self.plugin_config_schema: list = []

    def open_overlay(self, name: str):
        self.overlay = name
        self.overlay_idx = 0

    def close_overlay(self):
        self.overlay = None
        self.overlay_idx = 0

    def move_overlay_selection(self, delta: int, length: int):
        if length <= 0:
            self.overlay_idx = 0
            return
        self.overlay_idx = max(0, min(length - 1, self.overlay_idx + delta))

    def visible_list(self) -> list:
        return self.peers if self.view == "peers" else self.chats

    def move_selection(self, delta: int):
        items = self.visible_list()
        if not items:
            self.selected_idx = 0
            return
        self.selected_idx = max(0, min(len(items) - 1, self.selected_idx + delta))

    def selected_item(self):
        items = self.visible_list()
        if not items or self.selected_idx >= len(items):
            return None
        return items[self.selected_idx]

    def target_chat_id_for_selection(self):
        item = self.selected_item()
        if item is None:
            return None
        return item.get("user_id") if self.view == "peers" else item.get("id")

    def set_view(self, view: str):
        assert view in ("chats", "peers")
        self.view = view
        self.selected_idx = 0

    def set_messages(self, chat_id: str, messages: list):
        self.current_chat_id = chat_id
        self.messages = messages
        self.message_scroll = max(0, len(messages) - 1)

    def scroll_messages(self, delta: int):
        if not self.messages:
            return
        self.message_scroll = max(0, min(len(self.messages) - 1, self.message_scroll + delta))

    def enter_insert(self) -> bool:
        if self.current_chat_id is None:
            self.status = "open a chat first — Enter on a chat, or :new <address>"
            return False
        self.mode = "insert"
        self.compose_buffer = ""
        return True

    def cancel_insert(self):
        self.mode = "normal"
        self.compose_buffer = ""

    def enter_command(self):
        self.mode = "command"
        self.command_buffer = ""

    def cancel_command(self):
        self.mode = "normal"
        self.command_buffer = ""

    def toggle_focus(self):
        self.focus = "messages" if self.focus == "list" else "list"


# ---------------------------------------------------------------------------
# Command-mode parsing — pure function, no side effects beyond returning
# what the caller should do. Kept separate from AppState so it's trivially
# testable: given a command string, what action comes out?
# ---------------------------------------------------------------------------

def parse_command(cmd: str):
    """
    Returns (action, arg). action is one of:
    "quit", "refresh", "view_chats", "view_peers", "new_chat",
    "profiles", "new_profile", "settings", "help", "unknown"

    NOTE on ordering: "new-profile" must be checked before "new ", or
    ":new-profile foo" would parse as new_chat("-profile foo"). Tested
    for explicitly in test_tui.py rather than left to reviewer vigilance.
    """
    cmd = cmd.strip()
    if cmd in ("q", "quit"):
        return ("quit", None)
    if cmd == "refresh":
        return ("refresh", None)
    if cmd == "chats":
        return ("view_chats", None)
    if cmd == "peers":
        return ("view_peers", None)
    if cmd == "profiles":
        return ("profiles", None)
    if cmd == "settings":
        return ("settings", None)
    if cmd in ("help", "?"):
        return ("help", None)
    if cmd.startswith("new-profile"):
        return ("new_profile", cmd[len("new-profile"):].strip())
    if cmd.startswith("new "):
        return ("new_chat", cmd[4:].strip())
    if cmd == "requests":
        return ("requests", None)
    if cmd.startswith("accept "):
        return ("accept", cmd[len("accept "):].strip())
    if cmd.startswith("reject "):
        return ("reject", cmd[len("reject "):].strip())
    if cmd == "relay":
        return ("relay_status", None)
    if cmd.startswith("relay "):
        return ("relay_toggle", cmd[len("relay "):].strip())
    if cmd.startswith("nick "):
        return ("nick", cmd[len("nick "):].strip())
    if cmd.startswith("status "):
        return ("status", cmd[len("status "):].strip())
    if cmd.startswith("bio "):
        return ("bio", cmd[len("bio "):].strip())
    if cmd == "plugins":
        return ("plugins", None)
    if cmd == "plugins-scan":
        return ("plugins_scan", None)
    if cmd.startswith("plugins-add "):
        return ("plugins_add", cmd[len("plugins-add "):].strip())
    if cmd.startswith("plugins-add-url "):
        return ("plugins_add_url", cmd[len("plugins-add-url "):].strip())
    if cmd.startswith("plugins-update "):
        return ("plugins_update", cmd[len("plugins-update "):].strip())
    if cmd.startswith("plugins-check "):
        return ("plugins_check", cmd[len("plugins-check "):].strip())
    if cmd.startswith("plugins-remove "):
        return ("plugins_remove", cmd[len("plugins-remove "):].strip())
    if cmd.startswith("plugins-override "):
        return ("plugins_override", cmd[len("plugins-override "):].strip())
    if cmd.startswith("plugins-configure "):
        return ("plugins_configure", cmd[len("plugins-configure "):].strip())
    if cmd.startswith("trust "):
        return ("plugin_trust", cmd[len("trust "):].strip())
    if cmd.startswith("untrust "):
        return ("plugin_untrust", cmd[len("untrust "):].strip())
    if cmd == "selfcheck":
        return ("selfcheck", None)
    return ("unknown", cmd)


# ---------------------------------------------------------------------------
# Curses-facing driver. Everything that touches a real terminal or calls
# into app_core lives here; AppState above has none of that, by design.
# ---------------------------------------------------------------------------

class TUIApp:
    def __init__(self, stdscr, passphrase_arg=None, transport_port=None):
        self.scr = stdscr
        self.state = AppState()
        self._passphrase_arg = passphrase_arg
        self._transport_port = transport_port
        self._last_refresh = 0.0
        self._colors = False

    # ---- setup ----

    def _setup_colors(self):
        if not curses.has_colors():
            return
        curses.start_color()
        try:
            curses.use_default_colors()
            bg = -1
        except curses.error:
            bg = curses.COLOR_BLACK
        curses.init_pair(1, curses.COLOR_MAGENTA, bg)   # accent / header
        curses.init_pair(2, curses.COLOR_CYAN, bg)       # muted / timestamps
        curses.init_pair(3, curses.COLOR_RED, bg)        # errors
        curses.init_pair(4, curses.COLOR_GREEN, bg)      # verified badge
        curses.init_pair(5, curses.COLOR_YELLOW, bg)     # mode indicator
        self._colors = True

    def _c(self, n):
        return curses.color_pair(n) if self._colors else 0

    # ---- masked passphrase prompt (used before the main loop starts) ----

    def _prompt_text(self, label: str, mask: bool = False, initial: str = ""):
        """
        Modal single-line input. Returns the string, or None if cancelled
        with Esc. mask=True renders asterisks (passphrases); everything
        else shows what you typed, which matters for settings where you
        need to see the value you're editing.
        """
        h, w = self.scr.getmaxyx()
        box_w = min(70, max(20, w - 4))
        box = curses.newwin(3, box_w, h // 2 - 1, max(0, (w - box_w) // 2))
        box.keypad(True)
        buf = initial
        curses.curs_set(1)
        try:
            while True:
                box.erase()
                box.border()
                box.addstr(0, 2, f" {truncate(label, box_w - 6)} ")
                shown = "*" * len(buf) if mask else buf
                # Keep the tail visible when the value is longer than the box.
                shown = shown[-(box_w - 4):]
                box.addstr(1, 2, shown)
                box.refresh()
                ch = box.getch()
                if ch in (curses.KEY_ENTER, 10, 13):
                    return buf
                if ch == 27:  # Esc
                    return None
                if ch in (curses.KEY_BACKSPACE, 127, 8):
                    buf = buf[:-1]
                elif 32 <= ch <= 126:
                    buf += chr(ch)
        finally:
            curses.curs_set(0)

    def _prompt_passphrase(self, label: str):
        return self._prompt_text(label, mask=True)

    def _message(self, text: str, pair=0, pause=1.2):
        h, w = self.scr.getmaxyx()
        win = curses.newwin(3, min(70, w - 4), h // 2 - 1, max(0, (w - 70) // 2))
        win.border()
        win.addstr(1, 2, truncate(text, w - 8), self._c(pair))
        win.refresh()
        time.sleep(pause)

    # ---- identity / node startup flow ----

    def _startup(self) -> bool:
        """Returns True if the node started successfully."""
        if not app_core.identity.has_identity():
            self._message("No identity for this profile — creating one.", pause=5.0)
            p1 = self._prompt_passphrase("choose a passphrase")
            if p1 is None:
                return False
            p2 = self._prompt_passphrase("confirm passphrase")
            if p2 is None:
                return False
            if p1 != p2:
                self._message("passphrases did not match", pair=3)
                return False
            from enclave_messenger.core.identity.key_manager import passphrase_problem
            problem = passphrase_problem(p1)
            if problem:
                self._message(problem, pair=3)
                return False
            app_core.identity.generate_new_identity()
            app_core.identity.save_identity(passphrase=p1)
            passphrase = p1
        else:
            passphrase = self._passphrase_arg
            if passphrase is None:
                passphrase = self._prompt_passphrase("passphrase")
                if passphrase is None:
                    return False

        self.state.passphrase = passphrase
        try:
            app_core.start_node(passphrase=passphrase, transport_port=self._transport_port)
        except RuntimeError as e:
            self._message(str(e), pair=3, pause=2.0)
            return False
        return True

    # ---- data refresh (polling — see REFRESH_INTERVAL) ----

    def _refresh(self, force=False):
        now = time.time()
        if not force and (now - self._last_refresh) < REFRESH_INTERVAL:
            return
        self._last_refresh = now
        self.state.chats = app_core.get_chats()
        self.state.peers = app_core.get_peers()
        if self.state.current_chat_id:
            msgs = app_core.get_messages_decrypted(
                self.state.current_chat_id, self.state.passphrase
            )
            # Preserve scroll position at "latest" only if we were already there
            was_at_end = self.state.message_scroll >= len(self.state.messages) - 1
            self.state.messages = msgs
            self.state.message_scroll = (
                len(msgs) - 1 if was_at_end else min(self.state.message_scroll, max(0, len(msgs) - 1))
            )

    def _open_chat(self, chat_id: str):
        msgs = app_core.get_messages_decrypted(chat_id, self.state.passphrase)
        self.state.set_messages(chat_id, msgs)
        self.state.status = ""

    # ---- profiles / settings data ----

    def _load_profiles(self):
        try:
            self.state.profiles = _profiles.list_profiles()
        except Exception as e:
            self.state.profiles = []
            self.state.status = f"could not read profiles: {e}"

    def _load_settings(self):
        cfg = app_core.config
        self.state.settings_values = {
            "username":      cfg.username or "",
            "network_bind":  cfg.get_setting("network_bind", "lan"),
            "dht_enabled":   bool(cfg.get_setting("dht_enabled", False)),
            "dht_bootstrap": cfg.get_setting("dht_bootstrap", []) or [],
            "dht_public_ip": cfg.get_setting("dht_public_ip", "") or "",
        }

    # ---- contact requests (handshake) ----

    def _load_contact_requests(self):
        try:
            self.state.contact_requests = app_core.get_pending_contact_requests()
        except Exception as e:
            self.state.contact_requests = []
            self.state.status = f"could not load contact requests: {e}"

    def _accept_contact(self, peer_id: str):
        if not peer_id:
            return
        try:
            app_core.accept_contact_request(peer_id)
            self.state.status = "contact accepted"
        except Exception as e:
            self.state.status = f"accept failed: {e}"
        self._load_contact_requests()
        self._refresh(force=True)

    def _reject_contact(self, peer_id: str):
        if not peer_id:
            return
        try:
            app_core.reject_contact_request(peer_id)
            self.state.status = "contact rejected"
        except Exception as e:
            self.state.status = f"reject failed: {e}"
        self._load_contact_requests()

    def _resolve_peer_prefix(self, prefix: str) -> str | None:
        """Matches a typed-in prefix against known peers first, then
        pending contact requests (covers a stranger who's messaged us but
        that discovery hasn't independently seen yet)."""
        prefix = (prefix or "").strip()
        if not prefix:
            return None
        for p in self.state.peers:
            if p.get("user_id", "").startswith(prefix):
                return p["user_id"]
        for req in self.state.contact_requests:
            if req.get("peer_id", "").startswith(prefix):
                return req["peer_id"]
        return None

    # ---- plugins ----

    def _load_plugins(self):
        try:
            self.state.plugins = app_core.plugin_manager.get_all()
        except Exception as e:
            self.state.plugins = []
            self.state.status = f"could not read plugins: {e}"

    def _resolve_plugin_prefix(self, prefix: str):
        """Matches a typed-in id prefix against the plugins last loaded by
        :plugins — run that first if this comes back empty."""
        prefix = (prefix or "").strip()
        if not prefix:
            return None
        for p in self.state.plugins:
            if p.get("id", "").startswith(prefix):
                return p
        return None

    def _plugins_scan(self):
        """Same scanner web.py's /api/plugins/scan uses — reads Downloads
        and the upload staging dir, moves anything valid into plugins_dir(),
        still untrusted. Run synchronously; a scan is quick and this call
        only happens on explicit request (opening :plugins, or :plugins-scan)."""
        self._message("scanning Downloads and uploads for plugins…", pause=0.4)
        try:
            result = plugin_scanner.scan()
        except Exception as e:
            self.state.status = f"scan error: {e}"
            return
        candidates = result.get("candidates", {}).values()
        moved = sum(1 for c in candidates if c.get("status") == "moved")
        other = len(result.get("candidates", {})) - moved
        if moved:
            app_core.plugin_manager.discover()   # pick up what the scanner just moved in
        self._load_plugins()
        if moved or other:
            self.state.status = f"scan done — {moved} plugin(s) moved in, {other} other finding(s)"
        else:
            self.state.status = "scan done — nothing found in Downloads or uploads"

    def _plugins_add(self, path: str):
        """:plugins-add <path> — stage a local file or folder (anywhere on
        disk, not just Downloads) for the next scan, by copying it into
        plugin_incoming_dir(). The original is left untouched; only the
        staged copy gets moved into plugins_dir() by the scan that follows."""
        path = (path or "").strip()
        if not path:
            self.state.status = "usage: :plugins-add <path to a plugin folder or .zip>"
            return
        src = os.path.expanduser(path)
        if not os.path.exists(src):
            self.state.status = f"no such file or folder: {src}"
            return
        dest_dir = paths.plugin_incoming_dir()
        paths.make_private_dir(dest_dir)
        name = os.path.basename(src.rstrip(os.sep))
        dest = os.path.join(dest_dir, name)
        try:
            if os.path.isdir(src):
                if os.path.exists(dest):
                    shutil.rmtree(dest)
                shutil.copytree(src, dest)
            else:
                shutil.copy2(src, dest)
        except OSError as e:
            self.state.status = f"could not stage {src}: {e}"
            return
        self.state.status = f"staged {name} — scanning…"
        self._plugins_scan()

    def _plugins_add_url(self, arg: str):
        """:plugins-add-url <url> [ref] — fetch and install straight from a
        git repository URL. Requires internet access; see scanner.py's
        add_from_url() for how github.com vs. a generic git host differ."""
        parts = (arg or "").split(None, 1)
        if not parts:
            self.state.status = "usage: :plugins-add-url <https-git-url> [branch-or-ref]"
            return
        url = parts[0]
        ref = parts[1].strip() if len(parts) > 1 else None
        self._message(f"fetching {url}…", pause=0.4)
        try:
            result = plugin_scanner.add_from_url(url, ref=ref)
        except Exception as e:
            self.state.status = f"install error: {e}"
            return
        if not result.get("ok"):
            self.state.status = result.get("error", "could not install from that URL")
            return
        app_core.plugin_manager.discover()
        self._load_plugins()
        plugin = result.get("plugin", {})
        self.state.status = (f"installed {plugin.get('display_name') or plugin.get('id')} "
                              f"— still untrusted, use :trust to run it")

    def _plugins_update_by_prefix(self, prefix: str):
        item = self._resolve_plugin_prefix(prefix)
        if not item:
            self.state.status = f"no known plugin matching {prefix!r} — run :plugins first"
            return
        self._message(f"checking for an update to {item.get('display_name') or item['id']}…", pause=0.4)
        try:
            result = plugin_scanner.update_plugin(item["id"])
        except Exception as e:
            self.state.status = f"update error: {e}"
            return
        if not result.get("ok"):
            self.state.status = result.get("error", "could not update this plugin")
            return
        app_core.plugin_manager.discover()
        self._load_plugins()
        self.state.status = (f"updated to v{result.get('version', '?')} "
                              f"— now untrusted again, use :trust to re-run it")

    def _plugins_check_by_prefix(self, prefix: str):
        item = self._resolve_plugin_prefix(prefix)
        if not item:
            self.state.status = f"no known plugin matching {prefix!r} — run :plugins first"
            return
        name = item.get("display_name") or item["id"]
        try:
            r = plugin_scanner.check_update(item["id"])
        except Exception as e:
            self.state.status = f"check error: {e}"
            return
        if not r.get("ok"):
            self.state.status = r.get("error", "could not check for updates")
        elif r.get("update_available") is True:
            self.state.status = f"{name}: update available (v{r.get('latest_version', '?')})"
        elif r.get("update_available") is False:
            self.state.status = f"{name}: up to date (v{r.get('installed_version', '?')})"
        else:
            self.state.status = r.get("note", f"{name}: could not determine — try :plugins-update")

    def _open_plugin_config(self, item: dict):
        schema = item.get("schema") or []
        if not schema:
            self.state.status = f"{item.get('display_name') or item['id']} has no configurable settings"
            return
        self.state.plugin_config_id = item["id"]
        self.state.plugin_config_schema = schema
        self.state.overlay_return = "plugins"
        self.state.open_overlay("plugin_config")

    def _open_plugin_config_by_prefix(self, prefix: str):
        item = self._resolve_plugin_prefix(prefix)
        if not item:
            self.state.status = f"no known plugin matching {prefix!r} — run :plugins first"
            return
        self._open_plugin_config(item)

    def _edit_plugin_config_field(self):
        schema = self.state.plugin_config_schema
        if not schema:
            return
        field = schema[self.state.overlay_idx]
        pid = self.state.plugin_config_id
        key = field.get("key")
        kind = field.get("type", "text")
        entry = next((p for p in self.state.plugins if p.get("id") == pid), None)
        current = dict((entry or {}).get("settings", {}))

        if kind == "toggle":
            current[key] = not current.get(key, False)
        elif kind == "select":
            options = [o.get("value") for o in (field.get("options") or [])]
            if not options:
                self.state.status = "no options defined for this field"
                return
            try:
                idx = options.index(current.get(key))
            except ValueError:
                idx = -1
            current[key] = options[(idx + 1) % len(options)]
        else:
            # A password field is never pre-filled with its real value
            # (same reasoning as the web UI) — leaving it blank here means
            # "keep what's already saved", not "clear it".
            initial = "" if kind == "password" else str(current.get(key, field.get("default", "")) or "")
            entered = self._prompt_text(field.get("label", key), mask=(kind == "password"), initial=initial)
            if entered is None:
                return
            if not (kind == "password" and entered == ""):
                current[key] = entered

        r = app_core.plugin_manager.configure(pid, current)
        if not r.get("ok"):
            self.state.status = r.get("error", "could not save settings")
        else:
            self.state.status = "saved"
        self._load_plugins()

    def _toggle_plugin_override(self, item: dict):
        sec = item.get("security", {}) or {}
        new_val = not sec.get("user_override", False)
        app_core.plugin_manager.set_override(item["id"], new_val)
        name = item.get("display_name") or item["id"]
        self.state.status = f"{name}: auto-disable protection {'enabled' if new_val else 'disabled'}"
        self._load_plugins()

    def _set_plugin_override_from_command(self, arg: str):
        parts = (arg or "").split(None, 1)
        if len(parts) < 2 or parts[1].strip().lower() not in ("on", "off"):
            self.state.status = "usage: :plugins-override <id-prefix> on|off"
            return
        item = self._resolve_plugin_prefix(parts[0])
        if not item:
            self.state.status = f"no known plugin matching {parts[0]!r} — run :plugins first"
            return
        new_val = parts[1].strip().lower() == "on"
        app_core.plugin_manager.set_override(item["id"], new_val)
        name = item.get("display_name") or item["id"]
        self.state.status = f"{name}: auto-disable protection {'enabled' if new_val else 'disabled'}"
        self._load_plugins()

    def _remove_plugin(self, item: dict):
        name = item.get("display_name") or item.get("id", "?")
        confirm = self._prompt_text(f"type remove to permanently delete '{name}'")
        if (confirm or "").strip().lower() != "remove":
            self.state.status = "not removed — confirmation text did not match"
            return
        r = app_core.plugin_manager.remove(item["id"]) or {}
        if r.get("ok") is False:
            self.state.status = r.get("error", "could not remove this plugin")
        elif r.get("warning"):
            self.state.status = r["warning"]
        else:
            self.state.status = f"removed {name}"
        self._load_plugins()

    def _remove_plugin_by_prefix(self, prefix: str):
        item = self._resolve_plugin_prefix(prefix)
        if not item:
            self.state.status = f"no known plugin matching {prefix!r} — run :plugins first"
            return
        self._remove_plugin(item)

    def _trust_plugin(self, item: dict):
        name = item.get("display_name") or item.get("id", "?")
        confirm = self._prompt_text(f"type trust to trust '{name}' (full computer access)")
        if (confirm or "").strip().lower() != "trust":
            self.state.status = "not trusted — confirmation text did not match"
            return
        r = app_core.plugin_manager.trust(item["id"]) or {}
        if r.get("ok") is False:
            self.state.status = r.get("error", "could not trust plugin")
        else:
            self.state.status = f"trusted {name}"
        self._load_plugins()

    def _untrust_plugin(self, item: dict):
        app_core.plugin_manager.untrust(item["id"])
        self.state.status = f"revoked trust for {item.get('display_name') or item.get('id')}"
        self._load_plugins()

    def _toggle_plugin_enabled(self, item: dict):
        fn = app_core.plugin_manager.disable if item.get("enabled") else app_core.plugin_manager.enable
        r = fn(item["id"]) or {}
        if r.get("ok") is False:
            self.state.status = r.get("error", "failed")
        self._load_plugins()

    def _trust_plugin_by_prefix(self, prefix: str):
        item = self._resolve_plugin_prefix(prefix)
        if not item:
            self.state.status = f"no known plugin matching {prefix!r} — run :plugins first"
            return
        self._trust_plugin(item)

    def _untrust_plugin_by_prefix(self, prefix: str):
        item = self._resolve_plugin_prefix(prefix)
        if not item:
            self.state.status = f"no known plugin matching {prefix!r} — run :plugins first"
            return
        self._untrust_plugin(item)

    def _edit_selected_setting(self):
        field = SETTINGS_FIELDS[self.state.overlay_idx]
        if field["kind"] == "diagnostic":
            self.state.overlay_return = "settings"
            self.state.open_overlay("selfcheck")
            return
        key, kind = field["key"], field["kind"]
        cfg = app_core.config

        if kind == "bool":
            new_value = not self.state.settings_values.get(key)
            cfg.set_setting(key, new_value)
            self.state.status = f"{field['label']}: {'on' if new_value else 'off'} (applies on next node start)"
        else:
            current = self.state.settings_values.get(key)
            initial = ", ".join(current) if kind == "list" and current else (str(current) if current else "")
            entered = self._prompt_text(field["label"], initial=initial)
            if entered is None:
                return  # cancelled — leave the stored value untouched
            entered = entered.strip()
            if kind == "list":
                items = [x.strip() for x in entered.replace("\n", ",").split(",") if x.strip()]
                cfg.set_setting(key, items)
            elif key == "username":
                cfg.username = entered
            else:
                cfg.set_setting(key, entered or None)
            self.state.status = f"{field['label']} updated (applies on next node start)"

        self._load_settings()

    def _create_profile_interactive(self, name: str):
        """
        :new-profile — the TUI counterpart to the web UI's profile
        creation. Same shared backend call (create_profile_with_identity),
        so both surfaces create profiles identically, and same follow-up:
        actually start the new profile's web UI so it's usable
        immediately rather than just being a registry entry.
        """
        name = (name or "").strip()
        if not name:
            entered = self._prompt_text("new profile name")
            if entered is None:
                return
            name = entered.strip()
        if not name:
            self.state.status = "profile name required"
            return

        p1 = self._prompt_passphrase(f"passphrase for '{name}'")
        if p1 is None:
            return
        if not p1:
            self.state.status = "passphrase required — a profile with no identity can't be unlocked"
            return
        p2 = self._prompt_passphrase("confirm passphrase")
        if p2 is None:
            return
        if p1 != p2:
            self.state.status = "passphrases did not match — profile not created"
            return

        try:
            profile = app_core.create_profile_with_identity(name=name, passphrase=p1)
        except ValueError as e:
            self.state.status = str(e)
            return
        except Exception as e:
            self.state.status = f"profile registered but identity creation failed: {e}"
            return

        pid, err = self._spawn_profile_web(name, profile.get("web_port"))
        if pid:
            self.state.status = (f"created '{name}' — web UI on :{profile.get('web_port')} "
                                  f"(pid {pid})")
        else:
            self.state.status = (f"created '{name}', but couldn't start it: {err} — "
                                  f"run: python3 web.py --profile {name} "
                                  f"--port {profile.get('web_port')}")
        self._load_profiles()

    def _spawn_profile_web(self, name: str, web_port):
        """
        Starts a profile's web UI as a detached background process.
        Returns (pid, None) or (None, error_string).

        The PID is also printed to the ORIGINAL terminal's stdout (the one
        that launched this TUI) so there's a record of it after the TUI
        exits and the curses screen is gone — you need that pid to stop
        the thing later, and a status line that disappears on the next
        keypress is no use for that.
        """
        try:
            proc = spawn_web_profile(name, web_port)
            try:
                # Goes to the real terminal, not the curses screen. Harmless
                # here because curses redraws the full screen every loop
                # iteration anyway, and this lands in the scrollback that
                # survives after the TUI exits.
                print(f"[enclave] started profile '{name}' on port {web_port} — pid {proc.pid}",
                      file=sys.__stdout__, flush=True)
            except Exception:
                pass
            return proc.pid, None
        except OSError as e:
            return None, str(e)

    # ---- rendering ----

    def _draw(self):
        self.scr.erase()
        h, w = self.scr.getmaxyx()

        status = app_core.get_identity_status()
        header = f" project enclave — {status.get('username') or status.get('node_id', '')[:12]} "
        mode_tag = {"normal": "", "insert": "-- INSERT --", "command": ":"}[self.state.mode]
        self.scr.addstr(0, 0, truncate(header, w - 1), self._c(1) | curses.A_BOLD)
        if mode_tag:
            self.scr.addstr(0, max(0, w - len(mode_tag) - 1), mode_tag, self._c(5) | curses.A_BOLD)

        # A persistent banner, visible under every view and every overlay,
        # not just a one-time message — same idea as the web UI's sidebar
        # banner. Only takes up a row at all when there's something to say.
        sc = app_core.get_self_check()
        banner_rows = 0
        if not sc.get("ok", True):
            n = len(sc.get("warnings", []))
            warn = f" ! self-check found {n} issue{'s' if n != 1 else ''} — :selfcheck for details "
            self.scr.addstr(1, 0, truncate(warn, w - 1).ljust(w - 1), self._c(3) | curses.A_BOLD)
            banner_rows = 1

        sep_row = 1 + banner_rows
        self.scr.hline(sep_row, 0, curses.ACS_HLINE, w)

        if self.state.overlay:
            self._draw_overlay(sep_row + 1, h - sep_row - 3, w)
        else:
            list_w = max(20, min(32, w // 3))
            self._draw_list(sep_row, 0, h - sep_row - 2, list_w)
            self.scr.vline(sep_row + 1, list_w, curses.ACS_VLINE, h - sep_row - 3)
            self._draw_main(sep_row + 1, list_w + 1, h - sep_row - 3, w - list_w - 1)

        self.scr.hline(h - 2, 0, curses.ACS_HLINE, w)
        self._draw_bottom(h - 1, w)
        self.scr.refresh()

    # ---- overlays: help / profiles / settings ----

    def _draw_overlay(self, top, height, width):
        name = self.state.overlay
        if name == "help":
            self._draw_help(top, height, width)
        elif name == "profiles":
            self._draw_profiles(top, height, width)
        elif name == "settings":
            self._draw_settings(top, height, width)
        elif name == "requests":
            self._draw_requests(top, height, width)
        elif name == "plugins":
            self._draw_plugins(top, height, width)
        elif name == "selfcheck":
            self._draw_selfcheck(top, height, width)
        elif name == "plugin_config":
            self._draw_plugin_config(top, height, width)

    def _draw_help(self, top, height, width):
        self.scr.addstr(top, 1, " help ", self._c(2) | curses.A_BOLD)
        for i, line in enumerate(HELP_TEXT):
            row = top + 2 + i
            if row >= top + height:
                break
            # Section headers (no leading spaces, non-empty) get the accent
            # colour so the three modes are scannable at a glance.
            attr = self._c(1) | curses.A_BOLD if line and not line.startswith(" ") else self._c(0)
            self.scr.addstr(row, 2, truncate(line, width - 3), attr)

    def _draw_profiles(self, top, height, width):
        self.scr.addstr(top, 1, " profiles ", self._c(2) | curses.A_BOLD)
        hint = "Enter: copy launch command   n: new profile   Esc: close"
        self.scr.addstr(top + 1, 2, truncate(hint, width - 3), self._c(2))

        if not self.state.profiles:
            self.scr.addstr(top + 3, 2, "(no profiles found)", self._c(2))
            return

        active = app_core.get_identity_status().get("profile")
        for i, p in enumerate(self.state.profiles):
            row = top + 3 + i
            if row >= top + height:
                break
            name = p.get("name", "?")
            mark = " (this one)" if name == active else ""
            label = (f" {name}{mark}   web :{p.get('web_port', '?')}"
                      f"   transport :{p.get('transport_port', '?')}")
            attr = curses.A_REVERSE if i == self.state.overlay_idx else self._c(0)
            self.scr.addstr(row, 1, truncate(label, width - 2).ljust(width - 2), attr)

    def _draw_settings(self, top, height, width):
        self.scr.addstr(top, 1, " settings ", self._c(2) | curses.A_BOLD)
        hint = "Enter: edit / toggle   Esc: close   (applies on next node start)"
        self.scr.addstr(top + 1, 2, truncate(hint, width - 3), self._c(2))

        for i, field in enumerate(SETTINGS_FIELDS):
            row = top + 3 + i
            if row >= top + height:
                break
            is_fail_diag = False
            if field["kind"] == "diagnostic":
                sc = app_core.get_self_check()
                is_fail_diag = not sc.get("ok", True)
                n = len(sc.get("warnings", []))
                shown = "ok" if not is_fail_diag else f"{n} issue(s) found — Enter for details"
            else:
                raw = self.state.settings_values.get(field["key"])
                if field["kind"] == "bool":
                    shown = "on" if raw else "off"
                elif field["kind"] == "list":
                    shown = ", ".join(raw) if raw else "(none)"
                else:
                    shown = str(raw) if raw else "(not set)"
            label = f" {field['label']:<32} {shown}"
            if i == self.state.overlay_idx:
                attr = curses.A_REVERSE
            elif is_fail_diag:
                attr = self._c(3)
            else:
                attr = self._c(0)
            self.scr.addstr(row, 1, truncate(label, width - 2).ljust(width - 2), attr)

    def _draw_requests(self, top, height, width):
        self.scr.addstr(top, 1, " contact requests ", self._c(2) | curses.A_BOLD)
        hint = "a: accept   r: reject   Esc: close"
        self.scr.addstr(top + 1, 2, truncate(hint, width - 3), self._c(2))

        reqs = self.state.contact_requests
        if not reqs:
            self.scr.addstr(top + 3, 2, "(no pending requests)", self._c(2))
            return
        for i, req in enumerate(reqs):
            row = top + 3 + i
            if row >= top + height:
                break
            name = req.get("username") or req.get("peer_id", "?")[:12]
            greeting = req.get("greeting", "")
            label = f" {name}   {truncate(greeting, 40)}" if greeting else f" {name}"
            attr = curses.A_REVERSE if i == self.state.overlay_idx else self._c(0)
            self.scr.addstr(row, 1, truncate(label, width - 2).ljust(width - 2), attr)

    def _draw_plugins(self, top, height, width):
        self.scr.addstr(top, 1, " plugins ", self._c(2) | curses.A_BOLD)
        hint = "t:trust e:enable u:untrust d:delete s:scan c:check U:update o:override g:configure Esc"
        self.scr.addstr(top + 1, 2, truncate(hint, width - 3), self._c(2))

        if not self.state.plugins:
            self.scr.addstr(top + 3, 2, "(no plugins found — press s to scan)", self._c(2))
            return
        for i, p in enumerate(self.state.plugins):
            row = top + 3 + i
            if row >= top + height:
                break
            name = p.get("display_name") or p.get("id", "?")
            if p.get("builtin"):
                kind = "builtin"
            elif p.get("trusted"):
                kind = "trusted"
            else:
                kind = "UNTRUSTED"
            sec = p.get("security", {}) or {}
            if sec.get("auto_disabled"):
                state_ = "AUTO-OFF"
            else:
                state_ = "on" if p.get("enabled") else "off"
            if sec.get("user_override"):
                state_ += " [protected]"
            label = f" {name:<24} v{str(p.get('version') or '?'):<8} {kind:<10} {state_}"
            attr = curses.A_REVERSE if i == self.state.overlay_idx else self._c(0)
            if i != self.state.overlay_idx:
                if sec.get("auto_disabled"):
                    attr = self._c(3)   # red — the watchdog turned this off on its own
                elif kind == "UNTRUSTED":
                    attr = self._c(3)   # red — not run yet, matches the web UI's warning
            self.scr.addstr(row, 1, truncate(label, width - 2).ljust(width - 2), attr)

    def _draw_selfcheck(self, top, height, width):
        self.scr.addstr(top, 1, " self-check ", self._c(2) | curses.A_BOLD)
        sc = app_core.get_self_check()
        warnings = sc.get("warnings", [])
        bottom = top + height - 2
        if not warnings:
            self.scr.addstr(top + 2, 2, "no issues found at startup", self._c(4))
        else:
            self.scr.addstr(top + 1, 2, f"{len(warnings)} issue(s) found at startup:",
                             self._c(3) | curses.A_BOLD)
            row = top + 3
            for w_text in warnings:
                if row > bottom:
                    break
                for line in textwrap.wrap(w_text, max(10, width - 4)):
                    if row > bottom:
                        break
                    self.scr.addstr(row, 2, truncate(line, width - 3), self._c(3))
                    row += 1
                row += 1   # blank line between warnings
        self.scr.addstr(top + height - 1, 2, truncate("press any key to close", width - 3), self._c(2))

    def _draw_plugin_config(self, top, height, width):
        pid = self.state.plugin_config_id
        schema = self.state.plugin_config_schema
        self.scr.addstr(top, 1, truncate(f" configure: {pid} ", width - 2), self._c(2) | curses.A_BOLD)
        hint = "Enter: edit/toggle/cycle   Esc: back"
        self.scr.addstr(top + 1, 2, truncate(hint, width - 3), self._c(2))

        entry = next((p for p in self.state.plugins if p.get("id") == pid), None)
        current = (entry or {}).get("settings", {})
        for i, field in enumerate(schema):
            row = top + 3 + i
            if row >= top + height:
                break
            kind = field.get("type", "text")
            val = current.get(field.get("key"))
            if kind == "toggle":
                shown = "on" if val else "off"
            elif kind == "password":
                shown = "(set)" if val else "(not set)"
            else:
                shown = str(val) if val not in (None, "") else str(field.get("default") or "(not set)")
            label = f" {str(field.get('label', field.get('key'))):<32} {shown}"
            attr = curses.A_REVERSE if i == self.state.overlay_idx else self._c(0)
            self.scr.addstr(row, 1, truncate(label, width - 2).ljust(width - 2), attr)

    def _draw_list(self, top, left, height, width):
        items = self.state.visible_list()
        title = "peers" if self.state.view == "peers" else "chats"
        self.scr.addstr(top, left, f" {title} ", self._c(2) | curses.A_BOLD)
        if not items:
            self.scr.addstr(top + 2, left + 1, "(none yet)", self._c(2))
            return
        for i, item in enumerate(items):
            row = top + 1 + i
            if row >= top + height:
                break
            if self.state.view == "peers":
                label = peer_list_label(item)
            else:
                peer_meta = app_core.peers.get(item.get("id", ""))
                label = chat_list_label(item, peer_meta)
            attr = self._c(0)
            if i == self.state.selected_idx:
                attr = curses.A_REVERSE
            self.scr.addstr(row, left, truncate(" " + label, width - 1).ljust(width - 1), attr)

    def _draw_main(self, top, left, height, width):
        if self.state.current_chat_id is None:
            msg = "select a chat (Enter) — or :new <address>"
            self.scr.addstr(top + height // 2, left + max(0, (width - len(msg)) // 2),
                             truncate(msg, width), self._c(2))
            return

        self.scr.addstr(top, left, truncate(f" {self.state.current_chat_id} ", width),
                         self._c(2) | curses.A_BOLD)

        visible_h = height - 2
        msgs = self.state.messages
        start = max(0, len(msgs) - visible_h) if self.state.message_scroll >= len(msgs) - 1 \
            else max(0, self.state.message_scroll - visible_h + 1)
        row = top + 1
        for m in msgs[start:start + visible_h]:
            if row >= top + height:
                break
            label, text = message_display_line(m)
            ts = fmt_time(m.get("timestamp"))
            verified = " ✓" if m.get("verified") else ""
            if label:
                line = f"{ts} {label}: {text}{verified}"
            else:
                line = f"{ts} me: {text}{verified}"
            pair = self._c(4) if m.get("verified") else self._c(0)
            self.scr.addstr(row, left, truncate(line, width), pair)
            row += 1

    def _draw_bottom(self, row, w):
        if self.state.mode == "insert":
            self.scr.addstr(row, 0, truncate("> " + self.state.compose_buffer, w - 1))
        elif self.state.mode == "command":
            self.scr.addstr(row, 0, truncate(":" + self.state.command_buffer, w - 1))
        elif self.state.status:
            self.scr.addstr(row, 0, truncate(self.state.status, w - 1), self._c(3))
        else:
            hint = "j/k move  Enter open  i compose  p peers  c chats  ? help  : cmd  q quit"
            self.scr.addstr(row, 0, truncate(hint, w - 1), self._c(2))

    # ---- input handling ----

    def _handle_overlay(self, ch):
        """
        Overlays own all key input while open, so normal-mode navigation
        can't fire underneath them. Esc (and q) always closes.
        """
        s = self.state
        if s.overlay in ("help", "selfcheck"):
            s.close_overlay()  # both close on any key, as their footer says
            if s.overlay_return:
                target, s.overlay_return = s.overlay_return, None
                s.open_overlay(target)
            return

        if s.overlay == "profiles":
            length = len(s.profiles)
        elif s.overlay == "requests":
            length = len(s.contact_requests)
        elif s.overlay == "plugins":
            length = len(s.plugins)
        elif s.overlay == "plugin_config":
            length = len(s.plugin_config_schema)
        else:
            length = len(SETTINGS_FIELDS)

        if ch in (27, ord("q")):
            s.close_overlay()
            # Returning from a drill-down overlay (plugin_config opened
            # from inside :plugins) goes back to its parent instead of
            # dropping straight to the main view — same idea as
            # help/selfcheck's overlay_return handling above, generalised
            # to any overlay that sets it.
            if s.overlay_return:
                target, s.overlay_return = s.overlay_return, None
                s.open_overlay(target)
        elif ch in (ord("j"), curses.KEY_DOWN):
            s.move_overlay_selection(1, length)
        elif ch in (ord("k"), curses.KEY_UP):
            s.move_overlay_selection(-1, length)
        elif ch in (curses.KEY_ENTER, 10, 13):
            if s.overlay == "settings":
                self._edit_selected_setting()
            elif s.overlay == "plugin_config":
                self._edit_plugin_config_field()
            elif s.overlay == "profiles" and s.profiles:
                p = s.profiles[s.overlay_idx]
                s.status = (f"python3 web.py --profile {p.get('name')} "
                             f"--port {p.get('web_port')}")
        elif ch == ord("n") and s.overlay == "profiles":
            self._create_profile_interactive("")
        elif ch == ord("a") and s.overlay == "requests" and s.contact_requests:
            req = s.contact_requests[s.overlay_idx]
            self._accept_contact(req.get("peer_id"))
        elif ch == ord("r") and s.overlay == "requests" and s.contact_requests:
            req = s.contact_requests[s.overlay_idx]
            self._reject_contact(req.get("peer_id"))
        elif ch == ord("s") and s.overlay == "plugins":
            self._plugins_scan()
        elif ch == ord("t") and s.overlay == "plugins" and s.plugins:
            self._trust_plugin(s.plugins[s.overlay_idx])
        elif ch == ord("u") and s.overlay == "plugins" and s.plugins:
            self._untrust_plugin(s.plugins[s.overlay_idx])
        elif ch == ord("e") and s.overlay == "plugins" and s.plugins:
            self._toggle_plugin_enabled(s.plugins[s.overlay_idx])
        elif ch == ord("U") and s.overlay == "plugins" and s.plugins:
            self._plugins_update_by_prefix(s.plugins[s.overlay_idx].get("id", ""))
        elif ch == ord("c") and s.overlay == "plugins" and s.plugins:
            self._plugins_check_by_prefix(s.plugins[s.overlay_idx].get("id", ""))
        elif ch == ord("d") and s.overlay == "plugins" and s.plugins:
            self._remove_plugin(s.plugins[s.overlay_idx])
        elif ch == ord("o") and s.overlay == "plugins" and s.plugins:
            self._toggle_plugin_override(s.plugins[s.overlay_idx])
        elif ch == ord("g") and s.overlay == "plugins" and s.plugins:
            self._open_plugin_config(s.plugins[s.overlay_idx])

    def _handle_normal(self, ch):
        s = self.state
        if ch == ord("?"):
            s.open_overlay("help")
        elif ch in (ord("j"), curses.KEY_DOWN):
            if s.focus == "messages":
                s.scroll_messages(1)
            else:
                s.move_selection(1)
        elif ch in (ord("k"), curses.KEY_UP):
            if s.focus == "messages":
                s.scroll_messages(-1)
            else:
                s.move_selection(-1)
        elif ch == ord("\t"):
            s.toggle_focus()
        elif ch in (curses.KEY_ENTER, 10, 13):
            if s.focus == "list":
                target = s.target_chat_id_for_selection()
                if target:
                    self._open_chat(target)
                    s.focus = "messages"
        elif ch == ord("i"):
            s.enter_insert()
        elif ch == ord("p"):
            s.set_view("peers")
        elif ch == ord("c"):
            s.set_view("chats")
        elif ch == ord("r"):
            self._refresh(force=True)
            s.status = "refreshed"
        elif ch == ord(":"):
            s.enter_command()
        elif ch == ord("q"):
            s.running = False

    def _handle_insert(self, ch):
        s = self.state
        if ch in (curses.KEY_ENTER, 10, 13):
            text = s.compose_buffer.strip()
            s.mode = "normal"
            s.compose_buffer = ""
            if text and s.current_chat_id:
                try:
                    ok = app_core.send_message(s.current_chat_id, text)
                    if not ok:
                        s.status = "send failed — peer may be offline"
                except Exception as e:
                    s.status = f"send error: {e}"
                self._open_chat(s.current_chat_id)  # refresh to show our own echo
        elif ch == 27:
            s.cancel_insert()
        elif ch in (curses.KEY_BACKSPACE, 127, 8):
            s.compose_buffer = s.compose_buffer[:-1]
        elif 32 <= ch <= 126:
            s.compose_buffer += chr(ch)

    def _handle_command(self, ch):
        s = self.state
        if ch in (curses.KEY_ENTER, 10, 13):
            cmd = s.command_buffer
            s.mode = "normal"
            s.command_buffer = ""
            self._run_command(cmd)
        elif ch == 27:
            s.cancel_command()
        elif ch in (curses.KEY_BACKSPACE, 127, 8):
            s.command_buffer = s.command_buffer[:-1]
        elif 32 <= ch <= 126:
            s.command_buffer += chr(ch)

    def _run_command(self, cmd: str):
        s = self.state
        action, arg = parse_command(cmd)
        if action == "quit":
            s.running = False
        elif action == "refresh":
            self._refresh(force=True)
            s.status = "refreshed"
        elif action == "view_chats":
            s.set_view("chats")
        elif action == "view_peers":
            s.set_view("peers")
        elif action == "new_chat":
            try:
                chat_id, addr_type = app_core.classify_address(arg)
                if addr_type == "ip":
                    # ip:port needs a live round trip to learn who's there
                    # before a chat means anything — see _connect_by_address.
                    self._connect_by_address(chat_id)
                else:
                    self._open_chat(chat_id)
                    s.view = "chats"
                    s.status = ""
            except ValueError as e:
                s.status = str(e)
        elif action == "profiles":
            self._load_profiles()
            s.open_overlay("profiles")
        elif action == "new_profile":
            self._create_profile_interactive(arg)
        elif action == "settings":
            self._load_settings()
            s.open_overlay("settings")
        elif action == "help":
            s.open_overlay("help")
        elif action == "requests":
            self._load_contact_requests()
            s.open_overlay("requests")
        elif action == "accept":
            peer_id = self._resolve_peer_prefix(arg)
            if peer_id:
                self._accept_contact(peer_id)
            else:
                s.status = f"no known peer/request matching {arg!r}"
        elif action == "reject":
            peer_id = self._resolve_peer_prefix(arg)
            if peer_id:
                self._reject_contact(peer_id)
            else:
                s.status = f"no known peer/request matching {arg!r}"
        elif action == "relay_status":
            try:
                st = app_core.get_relay_status()
                s.status = (f"relay: {'on' if st['enabled'] else 'off'} — "
                             f"{st.get('queued_envelopes', 0)} queued for "
                             f"{st.get('queued_recipients', 0)} peer(s)")
            except Exception as e:
                s.status = f"relay status error: {e}"
        elif action == "relay_toggle":
            val = arg.strip().lower()
            if val in ("on", "true", "1", "enable", "enabled"):
                app_core.set_relay_enabled(True)
                s.status = "relay enabled — this device will hold messages for offline peers"
            elif val in ("off", "false", "0", "disable", "disabled"):
                app_core.set_relay_enabled(False)
                s.status = "relay disabled"
            else:
                s.status = "usage: :relay on|off"
        elif action == "nick":
            parts = arg.split(None, 1)
            if not parts:
                s.status = "usage: :nick <peer-id-prefix> <nickname>"
            else:
                peer_id = self._resolve_peer_prefix(parts[0])
                nickname = parts[1] if len(parts) > 1 else ""
                if peer_id:
                    app_core.set_contact_nickname(peer_id, nickname)
                    self._refresh(force=True)
                    s.status = "nickname set" if nickname else "nickname cleared"
                else:
                    s.status = f"no known peer matching {parts[0]!r}"
        elif action == "status":
            app_core.set_profile_status(arg)
            s.status = "status updated"
        elif action == "bio":
            app_core.set_profile_bio(arg)
            s.status = "bio updated"
        elif action == "plugins":
            self._load_plugins()
            s.open_overlay("plugins")
        elif action == "plugins_scan":
            self._plugins_scan()
        elif action == "plugins_add":
            self._plugins_add(arg)
        elif action == "plugins_add_url":
            self._plugins_add_url(arg)
        elif action == "plugins_update":
            self._plugins_update_by_prefix(arg)
        elif action == "plugins_check":
            self._plugins_check_by_prefix(arg)
        elif action == "plugins_remove":
            self._remove_plugin_by_prefix(arg)
        elif action == "plugins_override":
            self._set_plugin_override_from_command(arg)
        elif action == "plugins_configure":
            self._open_plugin_config_by_prefix(arg)
        elif action == "plugin_trust":
            self._trust_plugin_by_prefix(arg)
        elif action == "plugin_untrust":
            self._untrust_plugin_by_prefix(arg)
        elif action == "selfcheck":
            s.open_overlay("selfcheck")
        else:
            s.status = f"unknown command: {cmd}"

    def _connect_by_address(self, address: str):
        """:new <ip:port> — resolve a manual address into a real peer."""
        s = self.state
        node = app_core.get_node()
        if node is None:
            s.status = "node isn't running — can't connect to an address yet"
            return
        try:
            peer = node.connect_to_address(address)
        except Exception as e:
            s.status = f"could not connect to {address}: {e}"
            return
        if not peer:
            s.status = f"no enclave node answered at {address}"
            return
        self._refresh(force=True)
        self._open_chat(peer["user_id"])
        s.view = "chats"
        s.status = f"connected to {peer.get('username') or peer['user_id'][:12]}"

    # ---- main loop ----

    def run(self):
        _silence_console_logging()
        curses.curs_set(0)
        self._setup_colors()
        self.scr.keypad(True)
        self.scr.timeout(200)  # ms — lets the loop poll for refresh without blocking forever

        if not self._startup():
            return

        self._refresh(force=True)
        try:
            while self.state.running:
                self._draw()
                ch = self.scr.getch()
                if ch == curses.KEY_RESIZE:
                    continue
                if ch != -1:
                    # Overlays intercept everything so the chat view
                    # underneath can't react to keys meant for them.
                    if self.state.overlay:
                        self._handle_overlay(ch)
                    elif self.state.mode == "normal":
                        self._handle_normal(ch)
                    elif self.state.mode == "insert":
                        self._handle_insert(ch)
                    elif self.state.mode == "command":
                        self._handle_command(ch)
                self._refresh()
        finally:
            app_core.stop_node()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="pe-em tui", description="Enclave Messenger terminal UI")
    parser.add_argument("--profile", default=None,
                         help="Profile name to run (defaults to active profile)")
    parser.add_argument("--passphrase", default=None,
                         help="Identity passphrase (prompted in-app if omitted — "
                              "prefer that over this flag, which lands in shell history)")
    parser.add_argument("--transport-port", type=int, default=None,
                         help="P2P transport port override")
    args = parser.parse_args(argv)

    if args.profile:
        app_core.config, app_core.chats, app_core.peers, app_core.identity, \
            app_core.log, app_core._active_profile = app_core._init_stores(args.profile)
        # Scoped to whichever profile's stores are loaded (directory/key
        # permissions, that profile's registry entry) — stale results from
        # the previous profile would be actively misleading, not just old.
        app_core.SELF_CHECK_RESULT = app_core.run_self_check()

    def _run(stdscr):
        TUIApp(stdscr, passphrase_arg=args.passphrase,
               transport_port=args.transport_port).run()

    curses.wrapper(_run)


if __name__ == "__main__":
    sys.exit(main())
