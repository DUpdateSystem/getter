# Unified Provider Setup Contract (`setup.*`)

Status: implemented contract (v1).

Both official/built-in providers and third-party providers use the **exact same** Lua `setup.*` finite-step state machine. There is no static host table bypass for built-in providers and no direct Lua UI rendering.

## Core Principles

1. **One contract for all providers.** Built-in setup scripts live in `crates/getter-core/src/setup/*.lua` (`BUILTIN_SETUP_MODULES`). Third-party setup scripts load from `{data-dir}/etc/getter/setup.d/*.lua` or caller registration through the exact same loader, sandbox, validator, and runner.
2. **Finite typed step primitives only.** Lua never returns widgets, layout trees, styles, colors, HTML, CSS, or arbitrary views. Every returned step must have `kind` equal to one of the 8 fixed primitives:
   - `auto_action`
   - `form`
   - `oauth_or_web`
   - `device_code_or_qr`
   - `host_capability`
   - `choice`
   - `done`
   - `error`
   Unknown keys and UI layout keys (`widgets`, `layout`, `style`, `color`, `html`, `view`, `components`, `children`, `css`, `render`, `template`, etc.) are rejected by strict Rust validation.
3. **One-tap anonymous flows skip multi-step wizards.** Zero-config and one-tap anonymous modes complete directly to `done` when prerequisites succeed.
4. **Secrets stay out of Lua and plaintext config.**
   - Lua only references slot names (`secret_ref`, e.g. `coolapk.cookie`, `github.pat`, `google_play.aas_token`).
   - Rust owns the `SecretStore` trait (`has`, `put`, `delete`). Android embeds Keystore-backed storage; tests and headless runs use `InMemorySecretStore`.
   - On `provider.setup.submit` for a `form` step containing `secret` fields, the Rust host validates and writes raw values directly into `SecretStore`, strips them from the payload, and passes only `{ secret_ref = "<ref>", present = true|false }` into Lua.
   - Raw secret values are never passed to Lua, never stored in Lua config files or SQLite, and never echoed in RPC responses, session state, or errors.
5. **Non-secret preferences stay in preset-templated Lua config.** This contract does not alter the simple-vs-advanced Lua config editor rules.
6. **Privileged ops stay in the host layer.** WebView login, OAuth browsers, root, Shizuku, and platform permissions are declared via `oauth_or_web` or `host_capability` steps. Lua never accesses the filesystem, shell, or arbitrary HTTP.

## Lua Module Interface

Each setup module runs in a fresh, pure sandbox (`ChunkMode::Text`, no `io`, `os`, `debug`, `package`, `require`, `load`, `loadfile`, `dofile`, `string.dump`, or `math.random`, bounded memory limit and instruction/wall-time hook) and returns a table with:

```lua
return {
  describe = function() ... end,          -- returns SetupDescriptor
  status = function(ctx) ... end,         -- returns SetupStatus (read-only)
  start = function(mode, ctx) ... end,    -- returns SetupStep (+ optional session_state)
  submit = function(session, input, ctx)  -- returns SetupStep (+ optional session_state)
  end,
  reset = function(ctx) ... end,          -- optional provider cleanup hook
}
```

Lua may return either a `SetupStep` table directly or an envelope `{ step = <SetupStep>, session_state = <plain JSON table> }` so stateless Lua callbacks can persist small non-secret step context inside the bounded in-memory host session.

### Host Context (`ctx`)

Passed into `status(ctx)`, `start(mode, ctx)`, `submit(session, input, ctx)`, and `reset(ctx)`:

- `ctx.provider_id`: string
- `ctx.has_secret(secret_ref)` -> boolean (never returns the secret value)
- `ctx.has_capability(capability_id)` -> boolean
- `ctx.run_action(action_id, params?)` -> `{ ok = true, ... }` or `{ ok = false, code = "...", message = "..." }`

Built-in narrow host actions:

| Action ID | Behavior |
| --- | --- |
| `coolapk.ensure_guest_device` | Calls `coolapk_guest_device_identity(data_dir)`; returns `{ ok, ready, masked_id, persisted }` |
| `coolapk.guest_device_status` | Read-only check via `coolapk_peek_guest_device_identity(data_dir)`; returns `{ ok, ready, masked_id }` |
| `coolapk.reset_guest_device` | Calls `reset_coolapk_device_identity(data_dir)`; returns `{ ok, reset }` |
| `coolapk.probe` | Runs optional host live probe; offline default reports `{ ok = true, probe = "offline_skipped", device_ready }` |

Hosts may inject custom `HostCapabilityProvider` and `SetupActionHandler` implementations (for example Android `gplayapi 4.0.1` anonymous checkin and root `module.prop` manager detection).

## Identifier Rules

- `provider_id`: `^[a-z][a-z0-9_:-]{0,63}$`
- `secret_ref`, `capability`, `action_id`: dot-separated lowercase segments `^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$`, max 128 bytes.

## Schema Summary

### `SetupDescriptor`

- `provider_id`: string
- `display_name`: string
- `modes`: non-empty list ordered anonymous-first (`none` -> `anonymous` -> `account`):
  - `id`, `title`, `privacy_level` (`none` | `anonymous` | `account`), `recommended`, `one_tap`, `capabilities` (string array), optional `risk_note`
- `secret_refs`: declared `secret_ref` slots (cleared on `provider.setup.reset`)
- `host_capabilities`: declared host capabilities required by non-trivial flows
- `advanced_config_path`: optional non-secret Lua config file hint
- `platforms`: platform tags the software source serves, any of `android`, `linux`, `windows`, `macos`. Omitted or empty means cross-platform (all four). Tags are lowercased, de-duplicated and returned in canonical order `android`, `linux`, `windows`, `macos`; unknown tags are rejected. Returned by `provider.setup.list` and `provider.setup.describe`.

### `SetupStatus`

- `provider_id`: string
- `state`: `ready` | `unconfigured` | `needs_reauth` | `rate_limited` | `needs_root` | `unavailable` | `error`
- `active_mode`: optional string
- `identity_label`: optional **masked** human-readable label (never a raw secret or full device ID)
- `capabilities`: string array
- `secret_refs`: `[{ secret_ref, present }]`
- `retry_after_secs`: optional u64
- `message`: optional string

### `SetupStep` (8 Fixed Kinds)

Every variant uses `#[serde(deny_unknown_fields)]` and common fields `step_id`, `title`, optional `body`, and `actions` (`[{ id, label, style: "primary" | "secondary" }]`).

| `kind` | Step-specific fields |
| --- | --- |
| `auto_action` | `action_id`, optional `params` (non-secret map), optional `auto_proceed` |
| `form` | `fields` (non-empty array of typed fields: `text`, `secret`, `select`, `toggle`). Every `secret` field **must** declare `secret_ref`. |
| `oauth_or_web` | `url` (`https://`), `capability`, optional `secret_ref`, optional `capture_hint` |
| `device_code_or_qr` | `user_code`, `verification_url`, optional `qr_payload`, optional `poll_interval_secs`, optional `expires_in_secs` |
| `host_capability` | `capability`, optional `reason`, optional `optional` |
| `choice` | `choices` (non-empty array of `{ id, label, description?, privacy_level?, recommended? }`) |
| `done` | optional `active_mode`, optional `identity_label`, optional `capabilities`, optional `preferences` (non-secret map) |
| `error` | `error: { code, message, recoverable, fallback_mode? }` |

## JSON-RPC Surface

Dispatched via `getter_operations::handle_json_rpc_at(data_dir, request)`:

| Method | Params | Result |
| --- | --- | --- |
| `provider.setup.list` | `{}` | `{ providers: SetupDescriptor[] }` |
| `provider.setup.describe` | `{ provider_id }` | `SetupDescriptor` |
| `provider.setup.status` | `{ provider_id }` | `SetupStatus` |
| `provider.setup.start` | `{ provider_id, mode? }` | `{ session_id?, provider_id, mode, step, status }` |
| `provider.setup.submit` | `{ session_id, input }` | `{ session_id?, provider_id, mode, step, status }` |
| `provider.setup.cancel` | `{ session_id }` | `{ cancelled }` |
| `provider.setup.reset` | `{ provider_id }` | `{ provider_id, cleared_secret_refs, action_result?, status }` |

Sessions are bounded and held in memory only (max 64 sessions, 15-minute TTL, never written to SQLite).

## Error and Recovery Model

- Malformed RPC / unknown provider / unknown session: structured JSON-RPC error (`-32602`, `-32011`, `-32012`).
- Lua syntax/runtime/sandbox/schema violations: `-32013` with sanitized diagnostic message (never echoing raw secrets).
- Missing `lua` feature (e.g. non-Lua FFI builds): `-32010`.
- Provider-level failures (rate limit, unavailable bridge, denied permission): returned as a typed `error` step with `recoverable` and optional `fallback_mode`.

## Built-In Provider Mapping

| Provider ID | Default / Anonymous Path | Optional / Fallback Path | Secret Refs | Host Capabilities |
| --- | --- | --- | --- | --- |
| `coolapk` | One-tap `anonymous`: ensures persisted guest device ID + probe -> `done` | `fallback` `choice` -> Cookie `form` or WebView `oauth_or_web` | `coolapk.cookie` | `coolapk.web_login` |
| `github` | Zero-config `anonymous` (`none`) -> `done` | Optional `token` `form` (read-only PAT) | `github.pat` | — |
| `gitlab` | Zero-config `anonymous` (`none`) -> `done` | Optional `token` `form` (read-only token) | `gitlab.private_token` | — |
| `fdroid` | Zero-config `anonymous` (`none`) -> `done` | — | — | — |
| `izzyondroid` | Zero-config `anonymous` (`none`) -> `done` | — | — | — |
| `lsposed` | Zero-config `anonymous` (`none`) -> `done` | — | — | — |
| `google_play` | One-tap `anonymous`: `host_capability` / action `play.anonymous_checkin` -> `done` (honest unavailable if host bridge absent) | `account` `oauth_or_web` (`EmbeddedSetup`) or `dispenser` `form` (with risk note) | `google_play.aas_token` | `play.anonymous_checkin`, `play.webview_login` |
| `magisk` | `root` `host_capability` `root.detect_module_manager` -> `done` (manager detected) or read-only `done` (no root) | — | — | `root.detect_module_manager` |
