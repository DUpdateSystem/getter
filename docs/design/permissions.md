# Permission grants

Getter stores permission grants as text, not in SQLite. `main.db` and `cache.db` stay disposable caches for derived data. A grant is user state: it must stay readable, diffable, and hand-editable.

## File

`{data-dir}/etc/permissions`

Bootstrap creates the file with a comment header when it is missing. An absent file means nothing is granted. Built-in sources are not granted by default.

## Format

One granted permission id per line.

- Blank lines are ignored and kept when getter rewrites the file.
- A line whose first non-whitespace character is `#` is a comment and is kept.
- An inline `#` starts a comment after the id (`source:github # official API`).
- Ids use ASCII letters, digits, and `: . _ - /`. Anything else is a parse error that names the file and line. Getter does not skip that line.
- Duplicate ids are one grant. Revoke removes every line for that id and leaves comments in place.
- Writes go to `etc/.permissions.tmp` in the same directory, are flushed, then renamed over `etc/permissions`.

```text
# getter permission grants
source:github
network:host:api.github.com
allow_free_network
install:android/com.example
```

## Ids

| Id | Requested by |
| --- | --- |
| `source:github`, `network:host:api.github.com` | GitHub releases |
| `source:github:accelerator`, `network:host:api.github.com` | GitHub accelerator endpoint |
| `network:host:<mirror host>` | Each GitHub download mirror host from `etc/portage/mirrors` groups `github` / `github-origin`; a mirror without this grant is skipped and never contacted |
| `source:gitlab`, `network:host:gitlab.com` | GitLab releases |
| `source:gitlab-commit`, `network:host:gitlab.com` | GitLab commit source |
| `source:fdroid`, `network:host:<endpoint host>` | F-Droid, including a configured endpoint |
| `source:fdroid`, `source:fdroid:izzyondroid`, `network:host:apt.izzysoft.de` | IzzyOnDroid |
| `source:lsposed`, `network:host:modules.lsposed.org` | LSPosed catalog (canonical `modules.json`) |
| `source:lsposed`, `network:host:backup.modules.lsposed.org` | LSPosed official backup mirror, selected with `endpoint_id = "backup"`; also contacted as a fallback when the canonical catalog fails, but only if this host is granted |
| `source:lsposed`, `network:host:<custom host>` | LSPosed catalog from a custom `modules_url` |
| `source:coolapk`, `network:host:api2.coolapk.com` | CoolApk |
| `source:google_play`, `bridge:google_play` | Google Play, through the host bridge |
| `allow_free_network` | Package metadata `permission: ["allow_free_network"]` |
| `install:<package-id>` | A version script that declares an `install` table |

`list` treats builtin ids as requested even before a package exists. Script and install ids are requested by reading repository package files under `{data-dir}/repo`. Pending ids are requested and not granted. `grant-all-pending` appends those ids.

A source or script that is missing a grant fails with `permission_required` and the missing ids. It does not run the fetch, provider host call, or installer.

Google Play has no getter network host: getter never contacts Google Play itself, and the Android host bridge performs the Play traffic. The grant therefore pairs the source id `source:google_play` with the bridge capability `bridge:google_play`. `getter.provider.google_play.update_candidates` checks both ids with `require_builtin_source` before it calls the registered bridge, and fails with `permission_required` naming the missing ids when either is not granted. When both are granted but no bridge is registered, the call returns `available = false` with a `provider.google_play.bridge_unavailable` diagnostic instead of contacting Play.

## Surfaces

CLI, under `getter --data-dir <path>`:

- `permissions list [--source <source-id>] [--pending]`
- `permissions grant <permission-id>`
- `permissions revoke <permission-id>`
- `permissions grant-all-pending`

JSON-RPC 2.0, one object per line on the permissions TCP server, and the same body in-process:

- `permissions.list` params `{ "source"?: string, "pending"?: bool }`
- `permissions.grant` params `{ "id": string }`
- `permissions.revoke` params `{ "id": string }`
- `permissions.grantAllPending` params `{}`

List and grant-all results:

```json
{
  "path": "/path/to/data/etc/permissions",
  "permissions": [
    { "id": "source:github", "requested": true, "granted": false, "subjects": ["github"] }
  ],
  "pending": ["source:github"]
}
```

The C ABI `getter_permissions_json_rpc(data_dir, request)` returns that JSON-RPC response. Free it with `getter_string_free`. The Rust entry the Android `api_proxy` crate can call is `getter::rpc::permissions::handle_json_rpc_at` and `getter::rpc::permissions::run_json_rpc_server`. The existing `run_server_hanging` listener does not dispatch these methods.
