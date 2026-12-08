"""
main.py — Example Echo, a minimal reference plugin for Enclave Messenger.

What this demonstrates:
  - the required shape of a plugin (a single `Plugin(EnclavePlugin)` class)
  - a settings schema the UI renders into a form (see get_settings_schema())
  - reading and persisting a setting through the scoped `config` permission
  - reporting status back to the plugin list (see get_status())

What this deliberately does NOT do: touch the network, read peers or
chats, or see your identity. Those need the "network", "peers", "chats"
and "identity" permissions respectively — see ../../PLUGINS.md for what
each one actually grants through PluginCore, and copy this file as your
starting point once you need them.

This file is never imported automatically. Like any plugin, it only runs
once you've explicitly trusted it (see "Trust" in ../../PLUGINS.md) — the
same is true of your own copy of it, even though it shipped with Enclave.
"""
from __future__ import annotations

import datetime

from enclave_messenger.core.plugins.base import EnclavePlugin, PluginCore

_DEFAULT_GREETING = "Hello from the example plugin!"
_CONFIG_KEY = "example_echo_greeting"


class Plugin(EnclavePlugin):
    name = "example_echo"
    display_name = "Example Echo"
    description = "Logs a configurable greeting when enabled."
    version = "1.0.0"
    author = "Project Enclave"

    def __init__(self):
        super().__init__()
        self._greeting = _DEFAULT_GREETING
        self._enabled_at: str | None = None

    # --- Lifecycle -----------------------------------------------------

    def enable(self, core: PluginCore) -> None:
        super().enable(core)
        saved = self._config_get(_CONFIG_KEY)
        if saved:
            self._greeting = saved
        self._enabled_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
        # A real plugin would use the LogStore the app already has, not
        # print(); this just keeps the example copy-pastable with zero
        # other imports.
        print(f"[example_echo] enabled: {self._greeting}")

    def disable(self) -> None:
        print("[example_echo] disabled")
        super().disable()

    # --- Settings --------------------------------------------------------
    # The UI builds a form from this list and calls configure() with
    # whatever the user submitted. Field shape: key, label, type ("text",
    # "password", "number", "toggle", "select"), required, default, and
    # optionally hint / options (for "select").

    def get_settings_schema(self) -> list[dict]:
        return [
            {
                "key": "greeting",
                "label": "Greeting message",
                "type": "text",
                "required": False,
                "default": _DEFAULT_GREETING,
                "hint": "Printed each time this plugin is enabled.",
            },
        ]

    def configure(self, settings: dict) -> None:
        greeting = (settings or {}).get("greeting")
        if not greeting:
            return
        self._greeting = greeting
        self._config_set(_CONFIG_KEY, greeting)

    # --- Status ----------------------------------------------------------

    def get_status(self) -> dict:
        if not self._enabled:
            return {"ok": False, "message": "disabled"}
        return {"ok": True, "message": f"enabled since {self._enabled_at}"}

    # --- Small helpers -----------------------------------------------------
    # core.config (when the "config" permission is declared) is the SAME
    # ConfigStore the rest of the app uses — not sandboxed to this plugin.
    # See the "config is not namespaced" warning in ../../PLUGINS.md: always
    # prefix your own keys, and never read or write one you didn't define —
    # a plugin with this permission technically could reach keys like
    # "trusted_plugins" that control plugin trust itself.

    def _config_get(self, key: str):
        if self._core is None or self._core.config is None:
            return None
        return self._core.config.get(key)

    def _config_set(self, key: str, value) -> None:
        if self._core is None or self._core.config is None:
            return
        self._core.config.set(key, value)
