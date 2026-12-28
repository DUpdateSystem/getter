# Text state

Core design implemented on `master` (`repos.conf`, `package.*` parsers, `world`/`world_sets`/`sets/*`, `# pin-version:` isolation, `text-state-v1` migration, authority cutover, `world.*` RPC/CLI, `version pin`/`unpin`, `legacy-room-v17` stamp, unified `getter-ffi` RPC dispatch, and on-disk Portage-style text VDB at `var/db/pkg/<package-id>/CURRENT`). Remaining deferred items: starter `repo/metadata.jsonc` / `BootstrapStatus.repo_metadata` kept for bootstrap compatibility, plus separate `config.md`, `hooks.md`, and `config-ui.md` docs.

Getter's user state moves out of `main.db` into the same files Portage uses, with the same names, the same file-or-directory rules, and the same atom syntax. Package definitions stay Lua instead of ebuild. Where a getter package id or version string does not fit Portage's grammar, this document stops and asks the owner. It does not invent a second syntax.

`etc/permissions` from the permission-grant work stays where it is. It is not a Portage file.

Sources:

- [Portage `portage(5)`](https://dev.gentoo.org/~zmedico/portage/doc/man/portage.5.html) (Nov 2021 man page hosted by Zac Medico): `repos.conf`, `package.*` file-or-directory rules, `package.mask`, `package.unmask`, `package.accept_keywords`, `package.use`, `package.env`, `/etc/portage/sets/`, `/var/lib/portage/world`, `/var/lib/portage/world_sets`, atom `::repo` constraints.
- [Portage `make.conf(5)`](https://dev.gentoo.org/~zmedico/portage/doc/man/make.conf.5.html): `make.conf` as a directory, incremental variables. Variable assignments themselves are in [config.md](config.md).
- [PMS 8](https://projects.gentoo.org/pms/8/pms.html), dependency specification: operators `<`, `<=`, `=`, `>=`, `>`, `~`, the `=*` version prefix, and slot operators. `::repo` is a Portage extension documented in `portage(5)`, not a PMS atom.

## Layout

Paths are under the getter data directory. The Portage split is kept: site configuration in `etc/portage`, selected-set state in `var/lib/portage`.

```text
{data-dir}/etc/portage/repos.conf          # file, or a directory of files
{data-dir}/etc/portage/make.conf.lua       # see config.md
{data-dir}/etc/portage/package.mask        # file or directory
{data-dir}/etc/portage/package.unmask
{data-dir}/etc/portage/package.accept_keywords
{data-dir}/etc/portage/package.use
{data-dir}/etc/portage/package.env
{data-dir}/etc/portage/package.license     # present, unused until licenses exist
{data-dir}/etc/portage/sets/<name>
{data-dir}/etc/portage/bashrc.lua          # see hooks.md
{data-dir}/etc/portage/env/                # see config.md and hooks.md
{data-dir}/etc/portage/patches/            # see hooks.md
{data-dir}/etc/permissions                 # already shipped; not under portage/
{data-dir}/var/lib/portage/world
{data-dir}/var/lib/portage/world_sets
{data-dir}/var/db/pkg/<package-id>/CURRENT # Portage-style plain-text VDB (T4/T5 lossless; separate from pin_version)
{data-dir}/var/lib/getter/migrations/      # non-Portage stamps; see below
{data-dir}/repo/<repo-id>/                 # repository location (Lua packages)
```

`portage(5)`: `make.conf`, `repos.conf`, and every file whose name begins with `package.` may be a regular file or a directory. A directory is every member file, sorted in lexical order by file name, summed as one file. Names beginning with `.` or ending with `~` are skipped, matching Portage's usual backup-file ignore. Getter copies that rule.

Profiles (`make.profile`, profile `package.mask`, profile `package.use`) are part of Portage's stack. Getter has no profile tree yet. Until one exists, the profile layer is empty and only `{data-dir}/etc/portage` applies. When a profile is added it stacks underneath `/etc/portage`, which is the Portage order.

## repos.conf

`portage(5)` format, unchanged:

- `#` starts a comment. The man page says comments begin with `#` and there are no inline comments.
- A section is `[repository-name]`.
- Attributes are `attribute = value`.
- `[DEFAULT]` may set `main-repo`.
- Per-repository attributes used here: `location`, `priority`, `auto-sync`, `masters`, `sync-type`, `sync-uri`.
- Higher `priority` wins when the same package is in more than one repository. Getter already uses that direction: `local` is `100`, `official` is `0`, `autogen` is `-1`.
- `sync-type` empty means do not sync. The man page's default is empty. Legal non-empty values include `git`, `rsync`, `cvs`, `mercurial`, `svn`, `webrsync`.
- `auto-sync = yes` is the default when unset. `no` keeps the repo out of a full sync.
- `sync-git-branch` optionally selects the branch `repo.sync` clones and updates (unset means the remote default branch).
- `packages-subdir` optionally moves the package repository root below `location`. When set, package discovery, resolution, evaluation, and the read-only `repo.packages` RPC use `<location>/<packages-subdir>` instead of `<location>`, so a checkout that keeps Lua packages in a subdirectory (for example `DUpdateSystem/UpgradeAll-rules` on `lua-packages-v1`, with `packages/android/...` beside legacy `rules/`) exposes package ids such as `android/github/...` without the `packages/` prefix. The package repository root also anchors repository `luaclass/` modules and the reserved `.metadata/` directory: they are `<location>/<packages-subdir>/luaclass/` and `<location>/<packages-subdir>/.metadata/`, matching how Lua evaluation derives the repository root by walking up from the package directory. When `location` is unset, the default `{data-dir}/repo/<alias>` is used as `<location>`. The value must be a non-empty relative path of normal components: a leading `/`, a Windows drive prefix, `.` or `..` components, empty components, backslashes, and NUL bytes are rejected with a line-numbered `repos.conf` error. When set, the `location` directory and every existing component of `packages-subdir` must not be symlinks. When unset or empty, behavior is unchanged. `[DEFAULT]` does not supply `packages-subdir`. `repo.packages` reports `packages_subdir` on a `repos[]` entry only when it is set.
- `masters` is the overlay parent list. Names further to the right take precedence over names further to the left (`layout.conf` in `portage(5)`). Site `repos.conf` overrides the repository's own `layout.conf` for client operations.

If `repos.conf` is a directory, files are summed in lexical order. A later file that repeats a section overrides that section's attributes.

`repo/metadata.jsonc` today stores `priority` and `generated_repository` beside the `repositories` table, which stores the same priority again. After this design, `repos.conf` is the only site configuration for those facts. The jsonc file is not a second priority database.

Example `{data-dir}/etc/portage/repos.conf`:

```ini
# comments begin with #; no inline comments
[DEFAULT]
main-repo = official

[official]
location = /data/getter/repo/official
priority = 0
sync-type = git
sync-uri = https://example.invalid/getter-official.git
auto-sync = yes

[local]
location = /data/getter/repo/local
priority = 100
masters = official
auto-sync = no

# getter-autogen-target
[autogen]
location = /data/getter/repo/autogen
priority = -1
masters = official
auto-sync = no
```

`sync-type` is omitted on `local` and `autogen`, so it stays empty and those trees are not synced. That is the Portage default, and it matches trees getter already has on disk.

`# getter-autogen-target` on the line above a section marks the autogen target. It is not a new attribute. The default `autogen` repo is created only when autogen runs. A custom target must already exist. Target choice does not follow priority. In a `repos.conf/` directory, a `# getter-autogen-target` marker in a later-loaded file overrides an earlier file's marker; duplicate markers within the same file remain a line-numbered error.

`repositories.revision` and `repositories.api_version` are not `repos.conf` keys. The checkout's current revision is derived from the tree. `api_version` is a property of the Lua repository contents, not of site configuration. The tree wins. Those columns are not copied into `repos.conf`.

## Atoms

PMS operators, copied:

| Form | Meaning |
| --- | --- |
| `android/app/org.fdroid.fdroid` | all versions |
| `=android/app/org.fdroid.fdroid-1.20.0` | exactly `1.20.0` |
| `>=android/app/org.fdroid.fdroid-1.20.0` | `1.20.0` or newer |
| `<=android/app/org.fdroid.fdroid-1.20.0` | `1.20.0` or older |
| `>android/app/org.fdroid.fdroid-1.20.0` | strictly newer |
| `<android/app/org.fdroid.fdroid-1.20.0` | strictly older |
| `~android/app/org.fdroid.fdroid-1.20.0` | that version, any `-rN` revision |
| `=android/app/org.fdroid.fdroid-1.20*` | version prefix |
| `android/app/org.fdroid.fdroid:slot` | slot qualifier |
| `android/app/org.fdroid.fdroid::official` | repository constraint (`portage(5)`) |

Slot operators are accepted and rejected unless the slot is absent. `version_code` is not a slot. The error names the line.

Blockers (`!`, `!!`) and USE-dependencies (`cat/pkg[flag]`) are a line-numbered parse error until they have a meaning. They are not ignored.

### Where package ids do not match PMS

A PMS category and package name contain no `/`. The atom has one slash: `category/pn`. A getter `PackageId` is `kind "/" name`, and `name` may itself contain `/`. Real ids include `android/app/org.fdroid.fdroid` and `android/github/DUpdateSystem/UpgradeAll/net.xzos.upgradeall`. Dots are fine (`org.fdroid.fdroid` is a legal Portage package name). Extra slashes are not.

The whole getter package id is the atom's package string, slashes kept. `::alias` is the repository constraint. `local` is not a trust identity.

A line with no operator is the whole token. A line with an operator tries every `-`. A split is valid when the left side is a `PackageId` and the right side is the raw version string, stored losslessly. Versions need not start with a digit or match PMS. When known `PackageId`s are available from repository layout (just as Portage strips the known package prefix, e.g. `app-eselect/eselect-llvm` from `eselect-llvm-20220206.ebuild`), strip the matching `<package-id>-` prefix directly instead of guessing across `-` splits. Error as ambiguous only when multiple known package IDs match, or when no known-package set is supplied and multiple syntactic splits exist. Getter does not guess. `~` means that version and any `-rN`. Until getter has revisions, `~` matches that version only.

## package.mask, package.unmask, package.accept_keywords, package.use

Same atoms, same "one atom per line", same "comment lines begin with `#`", same "no inline comments" (`portage(5)` for `package.mask`, `package.accept_keywords`, and `package.env`). `package.use` allows the atom followed by space-separated flags, still with no inline comments.

Stacking, copied:

- `package.mask` and `package.unmask` are concatenated. A directory's files are lexical, then line order. Masks accumulate. `package.unmask` removes a matching mask. `portage(5)` says unmask does not override a KEYWORDS mask. Getter keeps that split: channel rejection is `package.accept_keywords`, not `package.unmask`.
- `package.accept_keywords` augments the accepted keyword set for one atom. Incremental: a later line adds tokens; `-token` removes one; `-*` clears. `package.keywords` is the older filename; if both exist, `portage(5)` says `package.accept_keywords` overrides `package.keywords`. Getter reads both, with that override.
- `package.use` is the same incremental list, per atom. Later files override the same flag. `-*` clears flags for that atom. No flag names are defined.

Profile `package.mask` would sit under the user file. The profile layer is empty.

Example `{data-dir}/etc/portage/package.mask`:

```text
# comment lines begin with #; no inline comments
# hide 1.20.0 and newer; this is a mask, not a pin
>=android/app/org.fdroid.fdroid-1.20.0

# hide prereleases of one package without changing ACCEPT_KEYWORDS
>=android/com.example-2.0.0_alpha
```

Example `{data-dir}/etc/portage/package.unmask`:

```text
# re-allow one version that a broader mask hid
=android/com.example-2.0.0_alpha1
```

Example `{data-dir}/etc/portage/package.accept_keywords`:

```text
# ~beta and ~prerelease are separate; live is not either of them
android/com.example ~prerelease
android/app/org.fdroid.fdroid **
```

Example `{data-dir}/etc/portage/package.use`:

```text
# no flag names are defined; the line shape is Portage's
android/com.example docs -examples
```

### pin_version

`pin_version` replaces the installed version as the comparison baseline only. It does not lock or hide versions. Installed `1.0`, pin `1.2`, upstream `1.3` still notifies `1.3`. It is never read from or written as `package.mask`.

Persist it as a full-line comment above the atom:

```text
# pin-version: 1.2
android/app/org.fdroid.fdroid
```

`pin` and `unpin` stay. UI and CLI show the installed version and the pin. Legacy `ignored_version` was copied into `pin_version` when the pin was empty; that column is not a mask. New ignores are `package.mask` atoms, not pins.

## world, world_sets, and sets

`portage(5)`:

- `/var/lib/portage/world`: one dependency atom per line. These are packages the user asked for, not dependencies.
- `/var/lib/portage/world_sets`: one set per line, each name starting with `@`.
- `/etc/portage/sets/<name>`: one atom or nested `@set` per line. Referenced as `@name`.
- `@world` is the world atoms plus the sets named in `world_sets`. Getter has no `@profile` or `@system`.

Example `{data-dir}/var/lib/portage/world`:

```text
# tags: favorite
# note: store client; do not replace with a play build
# pin-version: 1.2
android/app/org.fdroid.fdroid

# explicit repository binding (tracked_packages.repository_id)
android/com.example::official

android/github/DUpdateSystem/UpgradeAll/net.xzos.upgradeall
```

Example `{data-dir}/var/lib/portage/world_sets`:

```text
@work
```

Example `{data-dir}/etc/portage/sets/work`:

```text
# set-note: packages required for the office profile
android/com.example
@messaging
```

Example `{data-dir}/etc/portage/sets/messaging`:

```text
android/app/org.fdroid.fdroid
```

Example `{data-dir}/etc/portage/sets/disabled` (not listed in `world_sets`):

```text
# enabled = 0; kept out of @world so it is not selected
android/com.example.old
```

`enabled = false` is `sets/disabled`. `@disabled` is not in `world_sets`. `@world` does not select it. An enabled atom is a world line, or a member of a set that `world_sets` names.

`favorite` is the tag `favorite` on the world line, not a boolean and not a set.

`repository_id` null means no `::repo` (highest-priority repository wins). A non-null binding is `::repo` on the atom.

`package_resolution` is not stored:

| Current value | After migration |
| --- | --- |
| `official_repository_package` | Derived. Some repository `location` contains the Lua package. |
| `missing_package_definition` | Derived. The atom is in `@world` and no repository contains it. |
| `generate_local_package` | The atom is also listed in `etc/portage/sets/autogen`. An explicit binding to an unconfigured repository stays missing even if the same ID is in this set. `@autogen` is not in `world_sets`. Autogen writes the Lua package into the repository marked as the autogen target. Once the files exist, resolution becomes the derived "present in a repository" case. |

## Annotations

`portage(5)` does not define tags or notes. Comment lines are ignored. Getter's reading of those lines is a specialization. It uses only full-line comments, because `package.*` and `repos.conf` disallow inline comments, and world uses the same rule so one grammar covers every file.

Grammar, attached to the next atom:

- `# tags:` followed by comma-separated tokens. Tokens are ASCII letters, digits, and `-`. Example: `# tags: favorite, work`.
- `# note:` followed by free text through the end of the line. Several `# note:` lines concatenate with newlines.
- `# set-tags:` and `# set-note:` before the first atom in a set file attach to the set, not to an atom.
- Any other `#` line is opaque. Getter stores it and does not parse it.
- A blank line ends the attachment. A header comment does not stick to the first atom if a blank line separates them.
- Structured comments must sit in a contiguous block immediately above the atom.

Round-trip:

- Rewrites keep line order, blank lines, and the bytes of every opaque comment.
- Changing tags or notes rewrites only that atom's structured comment lines.
- Removing an atom removes its contiguous structured block and leaves surrounding opaque comments.
- Duplicate atoms in one file stay duplicated, in order. Portage world is a list of lines, not a set that getter is free to sort.
- The write is atomic: a temporary file in the same directory, flushed, then renamed over the target. Readers never see a partial file.
- An advisory `flock` on `{data-dir}/var/lib/portage/.config.lock` covers every rewrite of `world`, `world_sets`, `sets/`, `repos.conf`, and `package.*`.

Parse errors name the file and the 1-based line. The line is not skipped. A bad tag token, a `::` repository that is not in `repos.conf`, and an ambiguous version split are all errors.

### How tags and notes reach the app

Proposed operations, not implemented:

- CLI: `getter world list [--tag <tag>]`, `getter world show <atom>`, `getter world tag <atom> --add <tag> --remove <tag>`, `getter world note <atom>`.
- JSON-RPC: `world.list` params `{ "tag": string | null, "set": string | null }`, `world.show` params `{ "atom": string }`, `world.tag` params `{ "atom", "add": [string], "remove": [string] }`, `world.note` params `{ "atom", "text": string }`.
- `world.show` result includes `tags`, `notes`, `sets` (every set file that contains the atom), `repository` (from `::repo` or null), and `masked` / `visible_versions` from `package.mask` and keywords.
- List filters are tags and set names. Notes are for the detail view, not the default list row.

Tags and notes are filters and detail text on `world` and `sets/*` only. On `package.*` the same comment lines are kept and are not filters.

## Rows that are not Portage configuration

| `main.db` | Disposition |
| --- | --- |
| `repositories` id, priority, path | `repos.conf`. Display name is dropped. The section name is the id. |
| `repositories.revision`, `api_version` | Derived from the tree. Not configuration. |
| `tracked_packages` enabled, repository binding | `world` / `sets/disabled` / `::repo`. |
| `tracked_packages.favorite` | Tag `favorite`. |
| `tracked_packages.pin_version` | `# pin-version:` above the world atom. Not `package.mask`. |
| `tracked_packages.package_resolution` | Derived, plus `sets/autogen` for `generate_local_package`. |
| `migration_records` | Not a package file. Stamp `{data-dir}/var/lib/getter/migrations/<id>` plus `<id>.report` for the JSON report. Must survive a cache wipe so a legacy import does not run twice. |
| `autogen_transaction_commits` | Runtime crash recovery, not user configuration. The journal is already a directory `.autogen-transaction-*` with a JSON journal. A `COMMITTED` file in that directory replaces the SQL row. Recovery still rolls the journal back when the stamp is absent, then deletes the directory. |
| `download_tasks`, `task_events`, `install_handoffs` | Not migrated. Running tasks are not persisted. Already-downloaded files are kept. |

## What stays in SQLite

Rebuildable cache only, in `cache.db`:

- `evaluated_packages`
- `provider_responses` (fetched indexes, release JSON, provenance, digests)

A parse of `repos.conf` and `package.*` may be cached in `cache.db` later. Deleting `cache.db` must not lose world, masks, or grants. `main.db` stops being the authority for the rows above. Task tables are not copied into `cache.db`.

`etc/permissions` remains the grant file. It is not cached in SQLite.

## Writes, locks, errors, migration

Writes of any file in the layout use a same-directory temporary file, `fsync`, and `rename`. The config lock is held across the rename.

One-time migration from `main.db`:

1. If `{data-dir}/var/lib/getter/migrations/text-state-v1` exists, do nothing.
2. Before writing any of the five destinations below, compare all of them with the output generated from the current inputs. Reuse a regular file only if its bytes match exactly. This lets an interrupted migration resume without replacing published files. Reject links, directories and differing files, including empty files: the user may have deliberately cleared a file.
3. Write only missing files: `repos.conf`, `world` (with `# pin-version:` where a pin exists), `world_sets`, `sets/disabled`, and `sets/autogen`. Do not write pins into `package.mask`.
4. Copy each `migration_records` row to `var/lib/getter/migrations/`.
5. Write the stamp `text-state-v1`.
6. Leave the SQL rows in place until a later cutover stops reading them. The stamp means "text is the authority", not "the tables were dropped".

Priority for each repo: an explicit user `priority` if one was set, else the SQL value, else the default (`local` `100`, `autogen` `-1`, anything else `0`). Higher wins. Equal priorities break by lexicographic alias. If the sources disagree and it is unclear which the user set, write the conflict in the migration report and do not overwrite. After migration, `repos.conf` is the only priority source.
