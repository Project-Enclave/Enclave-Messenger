# Writing and managing Enclave Messenger plugins

A plugin is a Python module that runs **with your full privileges** — the
same access to your files, network, and (if you grant the permission)
your identity key that Enclave itself has. There is no sandbox. The
permission list in a plugin's manifest is a declaration of intent shown to
you before you trust it, not an enforcement boundary against the code
itself. Only install or trust a plugin whose code you've read, or whose
author you trust.

A working, tested starting point lives in
[`plugins/example-plugin/`](plugins/example-plugin/) next to this file —
copy that folder rather than starting from scratch.

## Folder layout

```
my_plugin/
    manifest.json
    main.py
    icon.svg        (optional)
```

Builtin plugins live in `src/enclave_messenger/core/plugins/builtin/`.
Everything else — anything you write or install — lives in your profile's
`plugins/` folder (see `paths.plugins_dir()`; `ENCLAVE_HOME` overrides this
for dev/test setups). A user plugin can never use an id a builtin already
uses; the scanner and the plugin manager both refuse that, regardless of
which one was discovered first.

## manifest.json

```json
{
  "id": "my_plugin",
  "display_name": "My Plugin",
  "description": "What it does.",
  "version": "1.0.0",
  "author": "You",
  "min_enclave_version": "1.0.0",
  "icon": "icon.svg",
  "permissions": ["config"]
}
```

`id`, `display_name`, `description`, and `version` are required — anything
missing them is rejected before a single line of the plugin's Python is
ever read. `icon` is optional: a relative path (png/jpg/jpeg/svg/gif/webp,
256 KB max) to a small image shown next to the plugin in the UI.
`min_enclave_version` is informational for now.

### Permissions

| Permission | Grants access to |
|---|---|
| `config`   | **The entire shared `ConfigStore`** — not sandboxed to this plugin (see note below) |
| `peers`    | Peer list (read) |
| `chats`    | Chat history (read/write) |
| `identity` | Your user ID and public key, wrapped read-only (`ReadOnlyIdentity` — private keys are never exposed) |
| `network`  | Send messages, register inbound callbacks (`core.node`) |

These are declared, not enforced beyond the one thing `build_core()`
(`core/plugins/security.py`) actually does: an attribute you didn't
declare the matching permission for is `None` on `PluginCore`. Nothing
else is scoped. In particular:

> **`config` is not namespaced to your plugin.** `core.config` is
> literally the same `ConfigStore` instance the rest of the app uses —
> the same object `PluginManager` itself reads and writes `trusted_plugins`
> and `plugins` through. A plugin with this permission can read or
> overwrite *any* key, including the ones that control which plugins are
> trusted. Always prefix your own keys (the example plugin uses
> `example_echo_greeting`) and never touch a key you didn't define
> yourself.

And regardless of what you declare, nothing stops your code from
importing `os`/`socket` directly — see the warning at the top of this
document.

## The watchdog

Every lifecycle call (`enable`, `disable`, `configure`, `get_status`) is
wrapped by `PluginSecurity.wrap()`, which measures duration and catches
exceptions:

- a call still running after **5 seconds** logs a warning;
- a call still running after **30 seconds** auto-disables the plugin;
- **3 consecutive exceptions** from the same method auto-disables it too.

An auto-disabled plugin stays registered (you don't lose its settings or
trust), just turned off, with the reason recorded and visible via
`PluginManager.get_all()`'s `security` field. There's a `user_override`
flag (`set_override()`) that suppresses auto-disable for a plugin going
forward — as of this document, nothing in the web UI or TUI exposes
setting it, so it's only reachable by calling
`app_core.plugin_manager.set_override(plugin_id, True)` directly.

## main.py

```python
from enclave_messenger.core.plugins.base import EnclavePlugin, PluginCore

class Plugin(EnclavePlugin):
    name = "my_plugin"
    display_name = "My Plugin"
    description = "What it does."
    version = "1.0.0"
    author = "You"

    def enable(self, core: PluginCore):
        super().enable(core)
        # your startup code here — core.config / core.peers / core.chats /
        # core.identity / core.node are populated only for permissions you
        # declared in the manifest; everything else is None

    def disable(self):
        super().disable()
        # your teardown code here

    def get_settings_schema(self):
        return [
            {"key": "api_key", "label": "API Key", "type": "password",
             "required": True, "default": ""},
        ]

    def configure(self, settings):
        # persist settings via core.config if you need to; see the example
        # plugin for one way of doing this defensively
        pass

    def get_status(self):
        return {"ok": True, "message": "Running"}
```

`main.py` must define exactly one `Plugin(EnclavePlugin)` subclass at
module level. Every method above has a working default from `EnclavePlugin`
— override only what you need.

### Settings schema fields

Each entry in `get_settings_schema()` is rendered into a form by the UI:

| Key | Meaning |
|---|---|
| `key` | the settings dict key `configure()` will receive |
| `label` | shown to the user |
| `type` | `"text"`, `"password"`, `"number"`, `"toggle"`, or `"select"` |
| `required` | whether the field must be filled in |
| `default` | pre-filled value |
| `options` | for `"select"`: a list of `{value, label}` |
| `hint` | optional help text shown under the field |

## Trust

Importing a plugin executes its top-level code. So a user-installed
plugin is **never loaded** until you explicitly trust it, and trust is
pinned to the exact sha256 of that version of `main.py` — editing the
file (by hand, or via an update) silently reverts it to untrusted. This
is the single security control actually enforced by the app; everything
else in this document is convention, not a guarantee.

Builtin plugins are trusted implicitly — they ship as part of the app
itself.

## Getting a plugin installed

There are four ways a plugin ends up in your `plugins/` folder, all
converging on the same scanner (`core/plugins/scanner.py`) and the same
untrusted-until-proven starting state:

1. **Drop it in `plugins/` yourself.** Picked up the next time the app
   discovers plugins (app startup, or a profile switch).
2. **Drop it (or a `.zip` of it) in your Downloads folder.** The plugins
   tab/screen rescans Downloads and the upload staging folder every time
   it's opened, and moves anything valid straight into `plugins/` —
   still untrusted.
3. **Upload a file** through the web UI's plugin tab. Staged into the
   same scan path as (2).
4. **Install from a git repository URL** (needs internet) — a
   `github.com` link is fetched as a plain zip download (no `git`
   required); any other git host falls back to `git clone --depth 1` if
   `git` is installed locally.

A `.zip` is expected to contain `manifest.json` and `main.py` either at
its root or one folder down (GitHub's "Download ZIP" wraps everything in
a single `<repo>-<branch>/` folder — this is handled automatically).
Zip extraction is capped (member count, total uncompressed size) and
guarded against path traversal; a rejected zip is guaranteed not to leave
anything behind in `plugins/`, even partially.

## Updating a git-installed plugin

A plugin installed via a git URL (not a manual drop, upload, or local zip)
gets a small `.enclave_install.json` written inside its own folder,
recording where it came from. Two related operations:

- **Check for updates** — cheap: for a `github.com` source, fetches only
  `manifest.json` (not the whole repo) and compares versions. Any other
  git host has no equivalent "just the one file" fetch, so this honestly
  reports "can't tell without a full fetch" rather than guessing.
- **Update** — re-fetches and replaces the plugin's files in place. Since
  trust is pinned to `main.py`'s hash, this always comes back untrusted
  afterwards, the same as if you'd edited the file by hand.

A plugin with no recorded source (dropped in manually, uploaded, or
installed from a local zip) can't be auto-updated — you'd re-install it
the same way you did the first time.

## Editing a plugin's settings

A plugin's `get_settings_schema()` fields are rendered into a real form —
web UI: inline on each plugin's card; TUI: `g` inside `:plugins`, or
`:plugins-configure <id-prefix>`.

One behavior worth knowing if you're writing a plugin with a `"password"`
field: the UI is never shown the real saved value (it's always blanked
before it gets there), so leaving that field blank when saving means "no
change" — not "clear it". Both UIs merge the real stored value back in
for a blank password field before calling `configure()`, since
`configure()` replaces the whole stored settings dict wholesale rather
than patching it.

## Removing a plugin

Removal disables it, strips its trust and saved settings, and deletes its
folder from disk. Builtins can never be removed this way. This is
irreversible on Enclave's side — a plugin installed from a git URL could
be fetched again afterwards, but one you dropped in by hand or uploaded
cannot be recovered by the app itself.

## Managing plugins

**Web UI** (Settings → Plugins): scan/upload/install-from-URL controls,
and per-plugin trust/untrust, enable/disable, check-for-updates, update,
and remove buttons.

**TUI** (`:plugins`): opens a browsable list. Inside it —

| Key | Action |
|---|---|
| `t` | trust |
| `e` | enable / disable |
| `u` | untrust |
| `d` | remove (permanent) |
| `s` | scan Downloads/uploads now |
| `c` | check for updates |
| `U` | update |

Equivalent commands also exist outside the overlay: `:plugins-scan`,
`:plugins-add <path>`, `:plugins-add-url <url> [ref]`,
`:plugins-update <id-prefix>`, `:plugins-check <id-prefix>`,
`:plugins-remove <id-prefix>`, `:trust <id-prefix>`,
`:untrust <id-prefix>`.

## Self-check

Separately from plugin management, the app runs a one-time self-check
every time it starts (see `run_self_check()` in `main.py`): Python
version, dependency availability, data/identity directory permissions,
and — relevant here — whether two plugins ever end up registered under
the same id. It's diagnostic only; nothing it finds stops the app from
starting. See the warning banner in the web UI or TUI, or `:selfcheck` /
Settings → diagnostics, for what it found on this run.
