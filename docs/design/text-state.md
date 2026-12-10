# Text state

Design only. Nothing in this document is implemented.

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

There is no Portage attribute for "the repository autogen writes into". Today's `generated_repository` in `repo/metadata.jsonc` is that fact. See owner question T1. The comment `# getter-autogen-target` immediately above `[autogen]` is a proposed getter reading of a comment Portage would ignore. It is not a new attribute.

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

Slot operators from PMS (`:slot`, `:*`, `:=`, `:slot/subslot`) are recognized so the grammar is the Portage grammar. Getter packages have no slot today. See owner question T2.

Blockers (`!`, `!!`) and USE-dependencies (`cat/pkg[flag]`) are PMS syntax. Getter does not have blockers or USE flags yet. The parser accepts the characters only so a later implementation can follow PMS. Until the owner maps them, a blocker or a USE-dependency is a parse error that names the line, not a silent ignore. See T3.

### Where package ids do not match PMS

A PMS category and package name contain no `/`. The atom has one slash: `category/pn`. A getter `PackageId` is `kind "/" name`, and `name` may itself contain `/`. Real ids include `android/app/org.fdroid.fdroid` and `android/github/DUpdateSystem/UpgradeAll/net.xzos.upgradeall`. Dots are fine (`org.fdroid.fdroid` is a legal Portage package name). Extra slashes are not.

Recommended mapping, for the owner to accept or replace (T4): the whole getter package id is the atom's category/package string, slashes included. Do not rewrite ids into a fake category.

A PMS version is split from the package name at a hyphen. Package names may also contain hyphens (`validate_name` allows `-`). Getter versions in the tree include strings that are not PMS versions, notably `0.13-beta.4` and `1.2.0-rc1`. The rightmost-hyphen rule would split `0.13-beta.4` into a version of `beta.4`.

Recommended mapping (T5):

- A line with no operator is the whole token. It is one package id. No version split.
- A line with an operator splits the version only after the operator. Every `-` is tried. A split is valid when the left side is a valid `PackageId` and the right side is a version that starts with a digit and is accepted by getter's existing version comparator.
- If more than one split is valid, the line is an error and the message lists the candidates. Getter does not guess.
- `~` still means "this version, any `-rN`". Getter versions do not use Portage revisions today. `~` is accepted and, until revisions exist, matches that version only.

`pin_version` of `1.20.0` on `android/app/org.fdroid.fdroid` is the atom `=android/app/org.fdroid.fdroid-1.20.0`. The operator is Portage's exact-version operator. Which file that atom is written to is below, and it is not a new filename.

## package.mask, package.unmask, package.accept_keywords, package.use

Same atoms, same "one atom per line", same "comment lines begin with `#`", same "no inline comments" (`portage(5)` for `package.mask`, `package.accept_keywords`, and `package.env`). `package.use` allows the atom followed by space-separated flags, still with no inline comments.

Stacking, copied:

- `package.mask` and `package.unmask` are concatenated. A directory's files are lexical, then line order. Masks accumulate. `package.unmask` removes a matching mask. `portage(5)` says unmask does not override a KEYWORDS mask. Getter keeps that split: channel rejection is `package.accept_keywords`, not `package.unmask`.
- `package.accept_keywords` augments the accepted keyword set for one atom. Incremental: a later line adds tokens; `-token` removes one; `-*` clears. `package.keywords` is the older filename; if both exist, `portage(5)` says `package.accept_keywords` overrides `package.keywords`. Getter reads both, with that override.
- `package.use` is the same incremental list, per atom. Later files override the same flag. `-*` clears flags for that atom. There is no USE flag vocabulary yet (T6).

Profile `package.mask` would sit under the user file. The profile layer is empty.

Example `{data-dir}/etc/portage/package.mask`:

```text
# comment lines begin with #; no inline comments
# lock the fdroid client to 1.20.0 (see T7)
<android/app/org.fdroid.fdroid-1.20.0
>android/app/org.fdroid.fdroid-1.20.0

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
# ~prerelease is the proposed testing keyword (T8)
android/com.example ~prerelease
# ** accepts every keyword, as in Portage
android/app/org.fdroid.fdroid **
```

Example `{data-dir}/etc/portage/package.use`:

```text
# flags are not defined yet (T6); the line shape is Portage's
android/com.example docs -examples
```

### pin_version and the old ignored version

`pin_version` is the update-check baseline. `select_update` compares candidates with that string instead of the installed version. The old `ignored_version` column was copied into `pin_version` when the pin was empty. There is no separate ignore column now.

Portage does not have a baseline override. People hold a package at one version by masking every other version. For pin `1.20.0` the Portage texts are:

```text
<android/app/org.fdroid.fdroid-1.20.0
>android/app/org.fdroid.fdroid-1.20.0
```

in `package.mask`. Strict `<` and `>` leave `=1.20.0` visible. That is the recommended migration of `pin_version` (T7).

A one-sided mask such as `>android/app/org.fdroid.fdroid-1.20.0` only hides newer candidates. It does not change the baseline. That is the closest Portage reading of the old ignore behavior, and it stays a mask, not a pin.

Putting `=atom-1.20.0` in `package.mask` would hide `1.20.0`. That is the opposite of a pin. Do not migrate pins that way.

Whether a two-sided mask also becomes the update-check baseline (today's `pin_version`, even when the installed version differs) is T7. Recommendation: yes, when the visible set for that package is exactly one concrete version. Otherwise the installed version stays the baseline.

## world, world_sets, and sets

`portage(5)`:

- `/var/lib/portage/world`: one dependency atom per line. These are packages the user asked for, not dependencies.
- `/var/lib/portage/world_sets`: one set per line, each name starting with `@`.
- `/etc/portage/sets/<name>`: one atom or nested `@set` per line. Referenced as `@name`.
- `@world` is the world atoms plus the sets named in `world_sets`. Portage's default `sets.conf` also pulls `@profile` and `@system`. Getter has neither. `@world` is `@selected` plus `@world_sets` until those exist (T9).

Example `{data-dir}/var/lib/portage/world`:

```text
# tags: favorite
# note: store client; do not replace with a play build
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

`enabled = false` has no Portage column. Recommendation (T10): write it to `sets/disabled` and do not put `@disabled` in `world_sets`. The atom is still recorded. `@world` does not select it. An enabled atom is a world line, or a member of a set that `world_sets` names.

`favorite` has no Portage column. Recommendation (T11): the tag `favorite` on the world line, not a second boolean. A set `@favorite` that is not in `world_sets` is the Portage-native alternative if tags are rejected.

`repository_id` null means no `::repo` (highest-priority repository wins). A non-null binding is `::repo` on the atom.

`package_resolution` is not stored:

| Current value | After migration |
| --- | --- |
| `official_repository_package` | Derived. Some repository `location` contains the Lua package. |
| `missing_package_definition` | Derived. The atom is in `@world` and no repository contains it. |
| `generate_local_package` | The atom is also listed in `etc/portage/sets/autogen`. `@autogen` is not in `world_sets`. Autogen writes the Lua package into the repository marked as the autogen target. Once the files exist, resolution becomes the derived "present in a repository" case. |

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

The same comment grammar applies on `world`, `sets/<name>`, and, if the owner wants notes on a mask, on `package.mask`. Recommendation: tags and notes are meaningful on `world` and `sets/*` only. On `package.*` they are preserved as opaque comments so a hand-written note is not eaten, but they are not filters.

## Rows that are not Portage configuration

| `main.db` | Disposition |
| --- | --- |
| `repositories` id, name, priority, path | `repos.conf`. Name is not a Portage attribute. Recommendation: keep the display name as an opaque `# name: ...` comment above the section, or drop it and use the section name. T12. |
| `repositories.revision`, `api_version` | Derived from the tree. Not configuration. |
| `tracked_packages` enabled, repository binding | `world` / `sets/disabled` / `::repo`. |
| `tracked_packages.favorite` | Tag `favorite`. T11. |
| `tracked_packages.pin_version` | Two-sided `package.mask`. T7. |
| `tracked_packages.package_resolution` | Derived, plus `sets/autogen` for `generate_local_package`. |
| `migration_records` | Not a package file. Stamp `{data-dir}/var/lib/getter/migrations/<id>` plus `<id>.report` for the JSON report. Must survive a cache wipe so a legacy import does not run twice. |
| `autogen_transaction_commits` | Runtime crash recovery, not user configuration. The journal is already a directory `.autogen-transaction-*` with a JSON journal. A `COMMITTED` file in that directory replaces the SQL row. Recovery still rolls the journal back when the stamp is absent, then deletes the directory. |
| `download_tasks`, `task_events`, `install_handoffs` | Not user state. Product runtime tasks are in memory across CLI invocations. These rows are the fake-task scaffold. Do not migrate them into `etc/portage`. See T13. |

## What stays in SQLite

Rebuildable cache only, in `cache.db`:

- `evaluated_packages`
- `provider_responses` (fetched indexes, release JSON, provenance, digests)

A parse of `repos.conf` and `package.*` may be cached in `cache.db` later. Deleting `cache.db` must not lose world, masks, or grants. `main.db` stops being the authority for the rows in the table above. After the cutover it can be removed. T13 decides whether the fake-task tables linger in `cache.db` or are dropped.

`etc/permissions` remains the grant file. It is not cached in SQLite.

## Writes, locks, errors, migration

Writes of any file in the layout use a same-directory temporary file, `fsync`, and `rename`. The config lock is held across the rename.

One-time migration from `main.db`:

1. If `{data-dir}/var/lib/getter/migrations/text-state-v1` exists, do nothing.
2. If a destination file already exists and is non-empty, stop with an error. Do not merge over a hand edit. T14.
3. Write `repos.conf`, `world`, `world_sets` (empty unless sets were implied), `sets/disabled`, `sets/autogen`, `sets/favorite` only if T11 chooses a set, and `package.mask` from pins.
4. Copy each `migration_records` row to `var/lib/getter/migrations/`.
5. Write the stamp `text-state-v1`.
6. Leave the SQL rows in place until a later cutover stops reading them. The stamp means "text is the authority", not "the tables were dropped".

`repo/metadata.jsonc` `priority` and `generated_repository` are read once for the migration if the SQL priority and the jsonc priority disagree. T15.

## Open questions for the owner

- **T1.** How is the autogen target repository marked without a new `repos.conf` attribute? Recommendation: the comment `# getter-autogen-target` on the line above that section. Rejecting that means the repository must be named `autogen`.
- **T2.** Slots. Recommendation: accept the syntax and reject any slot other than an absent slot, with a line-numbered error, until a slot mapping exists. Android `version_code` is not proposed as a slot.
- **T3.** Blockers and USE-dependencies. Recommendation: parse error until they have a meaning. Do not ignore them.
- **T4.** Package ids contain extra slashes. Recommendation: the whole getter id is the atom's package string. No rewriting.
- **T5.** Version split when the version itself contains a hyphen (`0.13-beta.4`). Recommendation: operator required for a version; try every `-`; if two splits are valid `PackageId` plus digit-leading version, error and list both. Comparison uses getter's existing version order, not PMS order, because those strings are not PMS versions.
- **T6.** `package.use` flags have no vocabulary. Recommendation: keep the file and the grammar; no flags are defined in this design.
- **T7.** `pin_version` as two `package.mask` lines (`<ver` and `>ver`), and whether that pair also replaces the update-check baseline. Recommendation: yes, the pair is the pin, and it is the baseline. A one-sided mask is only a mask.
- **T8.** Keyword names for `package.accept_keywords`. Recommendation: `stable` (default, like an arch keyword), `~beta`, `~prerelease`, and `**`. See [config.md](config.md).
- **T9.** `@world` without `@system` or `@profile`. Recommendation: world atoms plus `world_sets` only.
- **T10.** `enabled = false`. Recommendation: `sets/disabled`, not a member of `@world`.
- **T11.** `favorite`. Recommendation: tag `favorite`. Alternative: `sets/favorite` not listed in `world_sets`.
- **T12.** Repository display name. Recommendation: drop it; the section name is the id.
- **T13.** Fake-task tables. Recommendation: do not migrate; drop them when `main.db` stops being read. Do not put them in `cache.db`.
- **T14.** Migration meets an existing non-empty file. Recommendation: abort.
- **T15.** SQL priority and `repo/metadata.jsonc` priority differ. Recommendation: `repos.conf` gets the SQL value, and the jsonc value is mentioned in the migration report, not silently merged.
