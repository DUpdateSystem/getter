# Hooks and user patches

Implemented on `master` (all 10 exposed phases; `rc/hook/*.lua` audit invariants with read-only `getter_builtin`; leading-dot skip and `-- getter-hook: disabled` marker; `patches.rs` strict `-p1` user patch applier over RAII `WorkCopy`; 8 package/install phase execution with H7 `post_pkg_postinst` failure separation; `repos.conf` `sync-hooks-only-on-change` with `[DEFAULT]` inheritance and transitive `masters`; non-implicit `hook:postsync`/`hook:repo-postsync` permissions; and `postsync.d`/`repo.postsync.d` execution via `run_sync_hooks_for_events` / `run_sync_hooks_from_repos_conf`, plus `PORTAGE_LOGDIR` persistence preserving pre-error/abort hook logs). Live `sync-type = git` repository sync engine is implemented in `getter-operations::sync` (`RepoSyncBackend` / `GitCliSyncBackend`, `repo.sync` JSON-RPC, and `getter repo sync [<repo-id>...]` CLI) with strict URI/path validation, explicit-argv `git` invocation, deterministic ordering, partial-failure isolation, `PORTAGE_LOGDIR/sync/` persistence, and `#[cfg(feature = "lua")]`-gated `run_sync_hooks_from_repos_conf` invocation. Remaining deferral: `config-ui.md` Flutter UI. On-disk Portage-style plain-text VDB (`var/db/pkg/<package-id>/CURRENT`) is implemented in `getter-storage::text_state::vdb` and wired as the default via `FileInstalledManifestRefresher` (`NoopInstalledManifestRefresher` remains available for explicit opt-out).

Package definitions stay Lua. Hook files are Lua instead of bash. Paths, phase names, and ordering follow Portage. A hook must not bypass the permission grants in `etc/permissions`, and the getter kernel still never calls a platform API.

## What Portage actually does

Sources:

- [Portage `portage(5)`](https://dev.gentoo.org/~zmedico/portage/doc/man/portage.5.html): `/etc/portage/bashrc`, `/etc/portage/env/`, `/etc/portage/patches/`, `package.env`, `postsync.d/`, `repo.postsync.d/`.
- [Portage `ebuild(5)`](https://dev.gentoo.org/~zmedico/portage/doc/man/ebuild.5.html): phase functions, `EBUILD_PHASE`, `EBUILD_PHASE_FUNC`, `eapply_user`.
- [Portage `make.conf(5)`](https://dev.gentoo.org/~zmedico/portage/doc/man/make.conf.5.html): `FEATURES=test` gates the test phase. Variable config is [config.md](config.md), not this file.
- [Gentoo wiki, `/etc/portage/bashrc`](https://wiki.gentoo.org/wiki//etc/portage/bashrc): `pre_<phase>` / `post_<phase>`, sourcing order, `register_die_hook` / `register_success_hook`.
- [PMS 8](https://projects.gentoo.org/pms/8/pms.html), ebuild-defined phases: the phase function list below is the PMS list. Portage adds the `pre_`/`post_` wrappers and the user-patch directories.

### Global bashrc

`/etc/portage/bashrc` is sourced for every package, on every phase, after dependency resolution (`portage(5)`, wiki "Execution order"). It is bash. It may export variables and define functions.

If a function named `pre_<phase>` or `post_<phase>` exists, Portage calls it immediately before or after that phase. The phase names in those functions are the ebuild function names (`pre_pkg_setup`, `post_src_prepare`, `post_pkg_postinst`). The wiki lists them and warns that defining `pkg_postinst` itself replaces the ebuild implementation. Do not do that.

`EBUILD_PHASE` is the short name (`setup`, `unpack`, `prepare`, `preinst`, …). `EBUILD_PHASE_FUNC` is the full function name (`pkg_setup`, `src_unpack`, …). The wiki says not to branch on those variables in global scope: bashrc is sourced more than once per phase, and global scope is not "the current phase".

`register_die_hook` and `register_success_hook` register extra functions. Success hooks run only when the merge finishes cleanly. A file collision is enough to skip them.

`portage(5)` on `/etc/portage/env/`: files there that are per-package bashrc are sourced after `/etc/portage/bashrc`, in this order, later overriding earlier:

1. `/etc/portage/env/${CATEGORY}/${PN}`
2. `/etc/portage/env/${CATEGORY}/${PN}:${SLOT}`
3. `/etc/portage/env/${CATEGORY}/${P}`
4. `/etc/portage/env/${CATEGORY}/${PF}`

Those are not the same files as the ones named by `package.env`. `package.env` points at `/etc/portage/env/<name>` files in `make.conf` syntax, read early. The path-shaped files are bashrc, read late. `FEATURES` and `INSTALL_MASK` set in bashrc do not do what authors expect; `package.env` is the supported place (`portage(5)`).

### User patches

`eapply_user` (`ebuild(5)`, EAPI 6+) applies `/etc/portage/patches/` onto the unpacked source. Default `src_prepare` calls it. For EAPI 6 and newer, applying user patches is mandatory (`portage(5)`).

Directories, first match wins for a given patch file name (`portage(5)`):

1. `/etc/portage/patches/${CATEGORY}/${P}-${PR}[:${SLOT}]`
2. `/etc/portage/patches/${CATEGORY}/${P}[:${SLOT}]`
3. `/etc/portage/patches/${CATEGORY}/${PN}[:${SLOT}]`

`P` is name and version without revision. `PF` includes revision. `PN` is the name. More-specific directories replace less-specific ones when the file name is the same. Inside the chosen directory, files are applied in POSIX lexical order. Names end in `.patch` or, for EAPI 6+, `.diff`.

### Phase list and a normal install

PMS / `ebuild(5)` phase functions:

| Order | Function | When |
| --- | --- | --- |
| 1 | `pkg_pretend` | As early as possible, before dependencies are satisfied. Failure is `die`. The environment is not kept for later phases. |
| 2 | `pkg_nofetch` | Only when `SRC_URI` cannot be fetched. Message, then return. Must not `die`. |
| 3 | `pkg_setup` | Before the build. Working directory is the temp dir. |
| 4 | `src_unpack` | Unpack sources into `WORKDIR`. |
| 5 | `src_prepare` | Patches, including `eapply_user`. Working directory is `S`. |
| 6 | `src_configure` | Configure. |
| 7 | `src_compile` | Compile. |
| 8 | `src_test` | Tests. Run when `FEATURES` contains `test`. |
| 9 | `src_install` | Install into the image directory `D`, not the live system. |
| 10 | `pkg_preinst` | Live filesystem, before the merge. |
| 11 | `pkg_postinst` | Live filesystem, after the merge. |

Unmerge: `pkg_prerm`, then `pkg_postrm`.

Other entry points, not part of a normal merge: `pkg_config` (`emerge --config`), `pkg_info`.

`pkg_pretend` can abort the emerge. Later phases abort with `die`.

### Sync hooks and elog

`portage(5)`:

- `/etc/portage/postsync.d/`: each script, lexical order, after every repository has been synced. No arguments.
- `/etc/portage/repo.postsync.d/`: each script, lexical order, after one repository is synced. Arguments: repository name, `sync-uri`, `location`.
- `sync-hooks-only-on-change` in `repos.conf`: if true, skip postsync unless the repo changed or a master would have run hooks. Default no.

`make.conf(5)` `PORTAGE_ELOG_SYSTEM` (`save`, `mail`, `syslog`, custom) and `PORTAGE_ELOG_COMMAND` are elog, not phase hooks. They are configuration. [config.md](config.md) names them. This document does not turn elog into a Lua phase.

## Getter files

Under the data directory, the Portage paths, with `.lua` where Portage has bash:

```text
{data-dir}/etc/portage/bashrc.lua
{data-dir}/etc/portage/package.env
{data-dir}/etc/portage/env/<name>.lua                 # early config, selected by package.env
{data-dir}/etc/portage/env/<package-id>.lua           # late per-package hook file
{data-dir}/etc/portage/env/<package-id>:<slot>.lua    # only if T2 allows slots
{data-dir}/etc/portage/patches/<package-id>/
{data-dir}/etc/portage/patches/<package-id>-<version>/
{data-dir}/etc/portage/postsync.d/*.lua
{data-dir}/etc/portage/repo.postsync.d/*.lua
```

`<package-id>` is the getter id with slashes kept, so patches live at `patches/android/app/org.fdroid.fdroid/*.patch`.

`package.env` lines are Portage's: one atom, then one or more file names that live in `env/` and are config, not hooks. See [config.md](config.md).

Example `etc/portage/bashrc.lua`:

```lua
function pre_pkg_pretend(ctx)
  ctx:log("checking " .. ctx.package_id)
end

function post_pkg_postinst(ctx)
  ctx:log("installed " .. ctx.package_id .. " " .. (ctx.version or ""))
end
```

Example `etc/portage/patches/android/app/org.fdroid.fdroid/10-repository.patch`:

```diff
--- a/9999.lua
+++ b/9999.lua
@@ -1,3 +1,3 @@
 return fdroid.package {
-  endpoint_id = "official",
+  endpoint_id = "mirror",
 }
```

Example `etc/portage/repo.postsync.d/10-note.lua`:

```lua
function repo_postsync(ctx)
  ctx:log(ctx.repo .. " at " .. ctx.location)
end
```

## What a user patch is

Portage patches are unified diffs applied to the unpacked source tree. They are not a second copy of the ebuild.

A user patch is a `.patch` or `.diff` applied to a work copy of the package's Lua files (`*.lua`, and `metadata.jsonc` if the diff touches it). The repository tree is not modified. The work copy is discarded after the operation.

Directory order, copied from `portage(5)`, with getter ids:

1. `patches/<package-id>-<version>/` (version-specific; most specific)
2. `patches/<package-id>/`

No slot directory. Same file name in the more specific directory replaces the less specific one. Remaining files apply in POSIX lexical order. Default patch level `-p1`, as `eapply`.

A Lua table that overrides fields is not a patch. A `pre_src_prepare` hook may edit the work copy. There is no second override-table file.

## Hook API

Function names are Portage's: `pre_<phase>` and `post_<phase>`, where `<phase>` is the full function name (`pkg_pretend`, `src_prepare`, `pkg_postinst`). Getter does not use the short `EBUILD_PHASE` strings as function names.

```lua
function pre_src_prepare(ctx)
  -- read ctx, maybe edit the work copy, or abort
end
```

`ctx` fields, all read-only except where a phase says otherwise:

| Field | Meaning |
| --- | --- |
| `phase` | Short name, Portage's `EBUILD_PHASE` (`prepare`, `preinst`, …). |
| `phase_func` | Full name (`src_prepare`, `pkg_preinst`). |
| `package_id` | Getter package id. |
| `version` | Selected version, or nil if none. |
| `repo` | Repository id that won, or nil. |
| `atom` | The world atom, including `::repo` if the user wrote one. |
| `work_dir` | Work copy. Writable only in the prepare phase. |
| `image_dir` | Staged download/install tree. Writable only where the phase says so. |
| `candidate` | Selected update candidate. Read-only. |

Methods:

- `ctx:log(message)` records a line on the operation. It does not change the result.
- `ctx:abort(message)` fails the operation with a typed hook error that includes `phase_func` and the message. Later hooks and the phase body do not run.
- `ctx:host` is the same host API surface package Lua already has (`http_get` only where the phase is a fetch, provider calls, no installer). It is not a raw shell and it is not a platform API.

Hooks must not define `pkg_setup` or any other bare phase name. Those names belong to the package definition. A bare phase function in a hook file is a parse/load error.

`register_die_hook` and `register_success_hook` are not implemented. `ctx:abort` is the failure path.

Sync scripts are not phase functions. `postsync.d` exports `postsync(ctx)` with no repo arguments, matching `portage(5)`. `repo.postsync.d` exports `repo_postsync(ctx)` and `ctx` carries `repo`, `sync_uri`, and `location`.

## What a hook may change

| Phase | May abort | May write |
| --- | --- | --- |
| `pre_pkg_pretend` / `post_pkg_pretend` | yes | nothing |
| `pre_pkg_nofetch` / `post_pkg_nofetch` | no (`ebuild(5)` says do not `die`) | nothing |
| `pre_src_prepare` | yes | work copy, before patches |
| default prepare (`eapply_user`) | patch failure aborts | work copy |
| `post_src_prepare` | yes | work copy, after patches |
| `pre_pkg_preinst` / `post_pkg_preinst` | yes | nothing on the device; the handoff has not run in `pre_`, and has not finished in a way the hook can undo |
| `pre_pkg_postinst` / `post_pkg_postinst` | `post_pkg_postinst` failure is reported separately from device install failure. If the device install succeeded, refresh the installed manifest and do not roll back | nothing |
| sync hooks | yes, fails the sync result | nothing |

No hook writes `etc/portage`, `world`, or `etc/permissions`. No hook grants a permission. No hook calls PackageManager, a root shell, or an installer. Install stays a host handoff.

## Permissions

Hooks use the host APIs that already check grants. A missing grant is `permission_required` with the missing ids, and the hook stops. The kernel still does not touch the platform.

A package hook uses that package's grants. A global `bashrc.lua` network call fails unless that package has `allow_free_network`. Sync hooks use `hook:postsync` and `hook:repo-postsync`, which are not granted implicitly.

Per-package late env files are the same rule: the package's grants, not a second grant file.

Config files (`make.conf.lua`, files named by `package.env`) are not hooks. They are evaluated in the pure sandbox in [config.md](config.md): no I/O, no network, no host API.

## Order

For one package operation:

1. Build the config stack in [config.md](config.md) (profile, make.globals, make.conf, `package.env`). This is early, like Portage. It does not run hook functions.
2. Load `bashrc.lua`.
3. Load late env files that match this package, least specific first: `env/<package-id>.lua`, then `env/<package-id>-<version>.lua` if that file exists. No slot file. Later files replace same-named functions. A leading-dot file name is not loaded.
4. For each phase that this operation runs: `pre_<phase>`, the default body, `post_<phase>`.
5. The default `src_prepare` body is `eapply_user` and nothing else. Package Lua is not an ebuild phase function.

For sync:

1. Sync each repository whose `repos.conf` says to sync.
2. If `sync-hooks-only-on-change` is true and the tree did not change, skip that repository's `repo.postsync.d` hooks. Copied from `portage(5)`.
3. Run `repo.postsync.d` in lexical order for that repository.
4. After all repositories, run `postsync.d` in lexical order.

Lexical order is byte order of the file name, as Portage specifies for patches ("POSIX lexicographic order") and for postsync ("lexical order").

## Exposed phases

Exposed: `pkg_pretend`, `pkg_setup`, `pkg_nofetch` (log only, no abort), `src_unpack`, `src_prepare` (user patches), `src_install`, `pkg_preinst`, `pkg_postinst`, `postsync`, `repo_postsync`.

Not exposed: `src_configure`, `src_compile`, `src_test`, `pkg_prerm`, `pkg_postrm`, `pkg_config`, `pkg_info`, die hooks, success hooks. No `pkg_autogen` phase.

`post_pkg_postinst` failure is a separate result from device install failure. If the device install succeeded, refresh the installed manifest and do not roll back.

## Global wrappers

Phase hooks do not replace `rc/hook/*.lua`. Those scripts load in filename order. Original entry points stay reachable as `getter_builtin`. They cover packages, autogen, and luaclass. They cannot raise privilege or bypass policy. If an enabled script fails to load, stop immediately. A leading `.` on the file name means it is not discovered.

## Runtime log ring buffer (`runtime.logs`)

Besides the `PORTAGE_LOGDIR` files, every line written by `append_runtime_log_line` (downloads, sync) and `append_hook_logs_to_logdir` (hook `ctx:log` output and hook errors) is mirrored into a process-wide, bounded in-memory ring buffer (`getter_operations::runtime_logs`, default 1000 entries, override with `GETTER_RUNTIME_LOG_CAPACITY`). GitHub release rate limits and provider setup failures (`provider.setup.*` validation, Lua, or host errors) are recorded there as well. File logging is unchanged.

Both methods are served by the unified dispatcher (`handle_json_rpc_at`), so the JSON-RPC TCP server and the C ABI `getter_permissions_json_rpc` expose them.

| Method | Params | Result |
| --- | --- | --- |
| `runtime.logs` | `{ since_id?, level?, target?, limit? }` | `{ entries, next_since_id, dropped_count, total_buffered, remaining, capacity, latest_id }` |
| `runtime.logs.clear` | `{}` | `{ cleared }` |

- Entry: `{ id, timestamp, level, target, message, fields? }`. `id` starts at 1 and increases monotonically; it is never reused or reset by eviction or clear. `timestamp` is RFC 3339 UTC with milliseconds. `level` is one of `trace`, `debug`, `info`, `warn`, `error`. Targets look like `getter::download`, `getter::sync`, `getter::hooks`, `getter::provider::github`, `getter::provider::setup`.
- `since_id` keeps entries with `id > since_id`; `level` is a minimum severity; `target` is a substring match; `limit` defaults to 200 and is capped at 1000.
- `entries` are always chronological. With `since_id`, the oldest matching entries are returned and `next_since_id` is the last returned id (or the newest buffered id once caught up), so polling never skips entries; `remaining` counts matching entries still waiting. Without `since_id`, the newest matching entries are returned and `next_since_id` is `latest_id`.
- `dropped_count` (only with `since_id`) counts ids after `since_id` that were evicted or cleared before the poll.
- Invalid params return `-32602`.
- Every entry is redacted before storage: `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-App-Token`, `X-Api-Key`, `*token`, `password`, `*secret`, `github.pat`, `gitlab.pat` values, `Bearer`/`Basic` credentials, GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), GitLab `glpat-` tokens, and URL passwords become `[REDACTED]`, in both `message` and `fields`.
