# Hooks and user patches

Design only. The phase list is a proposal for the owner to cut down. It is not a decision.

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

`<package-id>` is the getter id (`android/app/org.fdroid.fdroid`), slashes included, so the path has those directories. That is the same extra-slash problem as atoms (text-state.md T4). Recommendation: one directory per id, slashes preserved, so `patches/android/app/org.fdroid.fdroid/*.patch`. See H1.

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

Recommendation: a getter user patch is a `.patch` or `.diff` applied to a **work copy** of the package's Lua files (`*.lua`, and `metadata.jsonc` if the diff touches it). The repository tree is not modified. The work copy is discarded after the operation.

Directory order, copied from `portage(5)`, with getter ids:

1. `patches/<package-id>-<version>/` (version-specific; most specific)
2. `patches/<package-id>/`

There is no Portage revision (`-rN`) and no slot directory until T2 and T5 in text-state.md are settled. Same file name in the more specific directory replaces the less specific one. Remaining files apply in POSIX lexical order. Default patch level `-p1`, as `eapply`.

A Lua table that overrides fields is not a patch. A hook may edit the work copy during `pre_src_prepare`. That is a hook, and it is ordered around `eapply_user`, not instead of it. See H2.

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

`register_die_hook` / `register_success_hook` are candidates (H3), not part of the recommended first set.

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
| `pre_pkg_postinst` / `post_pkg_postinst` | yes, but the install already happened; abort marks the operation failed and does not roll the device back | nothing |
| sync hooks | yes, fails the sync result | nothing |

No hook writes `etc/portage`, `world`, or `etc/permissions`. No hook grants a permission. No hook calls PackageManager, a root shell, or an installer. Install stays a host handoff.

## Permissions

Hooks use the host APIs that already check grants. A missing grant is `permission_required` with the missing ids, and the hook stops. The kernel still does not touch the platform.

Recommendation (H4): a hook runs with the grants of the package it is attached to, not with a private grant. A global `bashrc.lua` that calls the network fails unless that package's `allow_free_network` grant is present. Sync hooks are not attached to a package. Recommendation: they have no network grant unless `etc/permissions` contains an explicit id `hook:postsync` or `hook:repo-postsync`, which the user grants like any other id. They do not receive it automatically.

Per-package late env files are the same rule: the package's grants, not a second grant file.

Config files (`make.conf.lua`, files named by `package.env`) are not hooks. They are evaluated in the pure sandbox in [config.md](config.md): no I/O, no network, no host API.

## Order

For one package operation:

1. Build the config stack in [config.md](config.md) (profile, make.globals, make.conf, `package.env`). This is early, like Portage. It does not run hook functions.
2. Load `bashrc.lua`.
3. Load late env files that match this package, least specific first: `env/<package-id>.lua`, then `env/<package-id>-<version>.lua` if that file exists. Later files replace same-named functions.
4. For each phase that this operation runs: `pre_<phase>`, the default body, `post_<phase>`.
5. The default `src_prepare` body is `eapply_user` and nothing else. Package Lua is not an ebuild phase function.

For sync:

1. Sync each repository whose `repos.conf` says to sync.
2. If `sync-hooks-only-on-change` is true and the tree did not change, skip that repository's `repo.postsync.d` hooks. Copied from `portage(5)`.
3. Run `repo.postsync.d` in lexical order for that repository.
4. After all repositories, run `postsync.d` in lexical order.

Lexical order is byte order of the file name, as Portage specifies for patches ("POSIX lexicographic order") and for postsync ("lexical order").

## Candidate phases

These are candidates. The owner chooses which ones exist. Recommendation is in the last column.

Getter today: resolve and check an update, fetch metadata, select an artifact, download, verify, pre-install, install handoff, and (separately) repo sync and autogen. There is no uninstall implementation and no `emerge --config`.

| Candidate | Portage phase | Getter moment | Recommendation |
| --- | --- | --- | --- |
| `pkg_pretend` | `pkg_pretend` | Before resolve/check. Abort skips the package. | Expose. |
| `pkg_setup` | `pkg_setup` | After a candidate is selected, before metadata refetch or download. | Expose. |
| `pkg_nofetch` | `pkg_nofetch` | The selected artifact has no URL, or the download is not permitted. Log only. | Expose. Do not abort. |
| `src_unpack` | `src_unpack` | Metadata has been fetched. Copy the package Lua into the work dir. | Expose. |
| `src_prepare` | `src_prepare` | `eapply_user` on that work dir. | Expose. This is the patch phase. |
| `src_configure` | `src_configure` | Asset selection when more than one file matches. | Defer. Selection stays getter's. A hook here would fight the resolver. |
| `src_compile` | `src_compile` | Nothing is compiled. | Do not expose. Autogen is not a compile. |
| `src_test` | `src_test` | Manifest/digest verify, only if `FEATURES` contains `test`. | Defer. Verify already runs. A second test phase needs a reason. |
| `src_install` | `src_install` | Download into the image dir and verify. | Expose. The image dir is not the device. |
| `pkg_preinst` | `pkg_preinst` | Before the install handoff. Abort skips the handoff. | Expose. |
| `pkg_postinst` | `pkg_postinst` | After the host reports the handoff succeeded. Abort does not uninstall. | Expose. |
| `pkg_prerm` | `pkg_prerm` | Before uninstall. | Defer until an uninstall operation exists. |
| `pkg_postrm` | `pkg_postrm` | After uninstall. | Defer with `pkg_prerm`. |
| `pkg_config` | `pkg_config` | No `--config`. | Do not expose. |
| `pkg_info` | `pkg_info` | `app show` is a read. | Do not expose. A hook that runs on every read is surprising. |
| `postsync` | `postsync.d` | After all repository syncs. | Expose. |
| `repo_postsync` | `repo.postsync.d` | After one repository sync. | Expose. |
| die / success hooks | wiki bashrc | Operation failure or clean finish. | Defer. `ctx:abort` covers failure. |

Autogen is not given a phase. Generated Lua is a package tree. The next check runs the same `src_prepare` and patch path as any other package. See H5.

## Open questions for the owner

- **H1.** Patch and late-env paths use the package id with its slashes. Recommendation: keep the slashes so the path mirrors the id. Do not flatten.
- **H2.** Field overrides. Recommendation: not a patch format. A `pre_src_prepare` hook may edit the work copy. Reject a second "override table" file.
- **H3.** `register_die_hook` and `register_success_hook`. Recommendation: defer.
- **H4.** Grant scope. Recommendation: package hooks use that package's grants; sync hooks use `hook:postsync` and `hook:repo-postsync`, which start ungated only in the sense that they do nothing until granted. They are not implicit.
- **H5.** Autogen. Recommendation: no new phase. Confirm or ask for `pkg_autogen`.
- **H6.** Which rows in the candidate table are actually exposed. The recommendation column is not a decision.
- **H7.** May `post_pkg_postinst` abort? Recommendation: yes, as a failed result, with no device rollback.
- **H8.** Late env specificity. Portage has `PN`, `PN:SLOT`, `P`, `PF`. Recommendation for getter: `env/<package-id>.lua` then `env/<package-id>-<version>.lua`. No slot file until slots exist.
