# Configuration UI

Design only. The Flutter app is a client. Getter owns the files. The app does not write `etc/portage`, `world`, or `make.conf.lua` itself. Every thumb edit and every editor save is an RPC to getter, which edits the text and returns the new bytes' hash.

Most settings are toggles, sliders, pickers, and chips. Hand-written Lua stays valid. The simple form is shown only when the whole file matches the preset template for its kind. Otherwise the screen is a card that opens the code editor. Getter does not edit around user logic, and it does not disable single fields.

## Decided: simple versus advanced

Decided by the owner. Granularity is the whole file.

The criterion is template conformance, not "contains control flow." Getter defines, for each file kind, the grammar of files the simple UI can produce and can edit without changing anything else. The classifier formats a copy in memory, ignores comments and blank lines on that copy, and checks what remains against that template. It does not write the disk. Messy indentation and other whitespace never make a file advanced, because they disappear in that in-memory format.

Comments never make a file advanced. They are preserved on every write, including Save.

If what remains is not the template, the file is advanced. That includes control flow, function calls, unknown variables, unexpected expressions, and a different structure (a semicolon joining two assignments, a `return`, a local, a key the template does not list). The simple UI for that file is hidden. Tapping the card opens the editor on the file. There is no low-code mode that rewrites some lines and leaves the logic in place.

The path back is deleting the non-template parts and saving. The classifier runs again. If the remainder matches, the form comes back. Comments may stay.

Hook files are always advanced: `bashrc.lua`, late `env/<package-id>.lua`, `postsync.d/*.lua`, `repo.postsync.d/*.lua`. No template promotes them to a form. Patches are diffs, not a form either; the hook list can still show a row whose only action is "Open in editor".

No helper functions are in the template. A call does not match. The recommendation is an empty whitelist, and this design includes none.

### Templates

Comments and blank lines are stripped only for the check. They stay in the file.

**`make.conf.lua`, `make.globals.lua`, `make.defaults.lua`, and `env/<name>.lua` named by `package.env`.** A sequence of assignment statements, one per line. The name is in that kind's variable list from [config.md](config.md). The value is a literal string, number, boolean, or a table whose keys and values are those literals (the array sugar for incremental lists). Nothing else: no `function`, `if`, `for`, `while`, `repeat`, `goto`, `do`, `local`, `return`, calls, method calls, `..`, indexing, or arithmetic.

**`make.conf/` as a directory.** Each member is classified on its own. The simple settings screen that writes into that directory is shown only when every member is simple. One advanced sibling hides the form for the directory. The editor still opens a single file.

**`package.mask`, `package.unmask`, `package.accept_keywords`, `package.use`, `package.env`, `package.license`, `world`, `world_sets`, `sets/<name>`.** After comments and blanks are ignored, every remaining line matches the line grammar in [text-state.md](text-state.md) for that file (one atom, or an atom plus the tokens that file allows). A line the simple UI could not have written, and could not edit without rewriting neighbors, is a mismatch. A valid atom the user typed by hand is still simple: the template is the grammar, not "getter wrote this byte for byte."

**`repos.conf`.** After comments and blanks are ignored, the rest is sections and `attribute = value` for attributes this design lists (`location`, `priority`, `auto-sync`, `masters`, `sync-type`, `sync-uri`, `main-repo`). Any other attribute, or any line that is not that grammar, is advanced. The `# getter-autogen-target` comment does not count; it is a comment.

**Shipped `make.globals.lua`.** Not a user file. The form never edits it, simple or not.

### Classifier

Getter parses; the app does not. For a Lua file, classification formats a memory copy with the canonical formatter, then matches the template. For a Portage line file (`package.*`, `world`, `sets/`, `repos.conf`), classification canonicalizes whitespace in memory (trim ends of lines, one trailing newline) and then matches. Neither path writes the file. `config.classify` returns one mode per file:

```json
{
  "files": [
    {
      "path": "etc/portage/make.conf.lua",
      "kind": "make.conf",
      "mode": "advanced"
    },
    {
      "path": "etc/portage/package.mask",
      "kind": "package.mask",
      "mode": "simple"
    }
  ]
}
```

`mode` is `simple` or `advanced`. `file.read` repeats `mode` for that path. `hooks.list` does not return a simple mode; those paths are advanced.

`config.set`, `atom.add`, `atom.remove`, `sets.add`, `sets.remove`, `tags.set`, `notes.set`, and priority rewrites refuse a file whose mode is `advanced`. The code is `config.advanced`. The body is not written. The app then shows the card.

### UI states

- **Simple.** The form for that file (chips, slider, picker, reorder).
- **Advanced.** A card titled as an edit-in-code state. The primary action opens the editor. No switches bound to lines inside the file.
- **Hooks.** The same card, always. The phase list can still list functions and offer "Open in editor". Enable/disable stays U1 and only applies inside the editor's file, not as a form over an advanced chunk.

Saving from the editor (`file.write`) always classifies again. A file that returns to the template flips back to the form on the next `config.classify`.

## Decided: Save formats, then validates

Decided by the owner. Same idea as the Tailscale ACL editor ([admin ACL file](https://console.tailscale.com/admin/acls/file), [policy file syntax](https://tailscale.com/docs/reference/syntax/policy-file)): Save is the only write, and Save always formats and validates. A failed check does not write.

Whitespace in the user's file may be messy. That is fine. Opening a file does not reformat it. Classification does not reformat it on disk. Only Save does.

The pipeline is the same for the form and for the code editor:

1. **Format** to the canonical style for that kind. Comments are kept. Statement and line order are kept.
2. **Syntax.** The formatter's parse is this step. A file that cannot be parsed stops here.
3. **Semantic validation** on the formatted tree. For that file kind: required names exist, referenced names are known, hook function names are in the candidate list, and values have the types the schema allows. `package.*` and `world` check atoms, operators, and keywords. `repos.conf` checks attributes. Unknown `FEATURES` tokens are warnings, not a blocked save, matching `unknown-features-warn`.
4. **Atomic write** of the formatted bytes (same-directory temp file, flush, rename) only if steps 1–3 succeed. The returned `base_hash` is the hash of those bytes.

Any failure returns diagnostics and leaves the disk unchanged:

```json
{
  "code": "config.invalid",
  "diagnostics": [
    {
      "line": 4,
      "column": 1,
      "end_line": 4,
      "end_column": 12,
      "severity": "error",
      "message_i18n": "config.unknown_variable",
      "args": { "name": "DIST_DIR" }
    }
  ]
}
```

`config.set` and the other structured edits run this same pipeline on the file they would write. They still refuse an advanced file with `config.advanced` before formatting a new body over user logic.

### Formatter

Recommendation: [StyLua](https://github.com/JohnnyMorganz/StyLua) as a library for Lua files, and [full-moon](https://github.com/Kampfkarren/full-moon) for the AST. StyLua is the formatter and it already parses with full-moon, which keeps comment trivia. Semantic checks walk that AST. Do not write a second formatter.

Non-Lua files are not run through StyLua. Their canonical form is the Portage line shape: no trailing whitespace, a single trailing newline, comment text and line order unchanged.

Canonical Lua style is decided (U8). The formatter config getter ships, and the only config the Save pipeline uses:

```toml
indent_type = "Spaces"
indent_width = 2
column_width = 100
quote_style = "ForceDouble"
call_parentheses = "Always"
line_endings = "Unix"
```

`ForceDouble` is a StyLua `quote_style`. It always writes double quotes, including when that needs more escapes. `AutoPreferDouble` would switch to single quotes to avoid escapes, so two equivalent strings could format differently. `ForceDouble` does not.

StyLua has no trailing-comma switch. It always inserts a trailing comma on a multiline table and does not insert one on a single-line table ([StyLua#125](https://github.com/JohnnyMorganz/StyLua/issues/125), closed as "always trailing comma"). That is the required behavior, not an extra key in the snippet.

`syntax` stays StyLua's `LuaJIT`, matching getter's LuaJIT host. That key is not a style choice. Non-Lua files are still not run through StyLua.

This sits on [config.md](config.md), [text-state.md](text-state.md), and [hooks.md](hooks.md).

## 1. Schema

`config.schema` returns one document. The app caches it for the getter version. Strings that the user sees are i18n keys, not English sentences. Getter does not translate.

```json
{
  "version": 1,
  "variables": [
    {
      "name": "ACCEPT_KEYWORDS",
      "layer": ["profile", "globals", "make.conf", "package.env", "env"],
      "type": "incremental_list",
      "item": {
        "type": "enum",
        "values": ["stable", "~beta", "~prerelease", "**"]
      },
      "clear": "-*",
      "remove_prefix": "-",
      "description_i18n": "config.accept_keywords.description",
      "widget": "chips"
    },
    {
      "name": "MAKEOPTS",
      "type": "string",
      "pattern": "^-j[0-9]+$",
      "widget": "slider",
      "range": { "min": 1, "max": 16, "maps": "-j{n}" },
      "description_i18n": "config.makeopts.description"
    }
  ],
  "files": [
    {
      "id": "package.mask",
      "path": "etc/portage/package.mask",
      "entry": "atom",
      "description_i18n": "config.package_mask.description"
    },
    {
      "id": "world",
      "path": "var/lib/portage/world",
      "entry": "atom",
      "annotations": ["tags", "notes"]
    }
  ],
  "hooks": [
    {
      "phase_func": "pkg_pretend",
      "pre": "pre_pkg_pretend",
      "post": "post_pkg_pretend",
      "status": "candidate",
      "description_i18n": "hook.pkg_pretend.description"
    }
  ]
}
```

Field types the app must render without a custom screen:

| `type` | Thumb control | Incremental |
| --- | --- | --- |
| `bool` | switch | no |
| `enum` | picker or segmented button | no |
| `int` | slider plus stepper, with `range` | no |
| `string` | one-line field | no |
| `text` | multiline field (notes) | no |
| `incremental_list` | chips; add opens a dialog constrained to `item` | yes: add appends a token, remove writes `-token`, clear writes `-*` |
| `atom` | package search, then optional version operator picker | no |
| `string_list` | chips of free strings (set members that are not incremental) | no |

`widget` is a hint (`chips`, `slider`, `picker`, `switch`, `reorder`). The app may ignore it and use `type`.

Coverage the schema must include, one entry each:

- Every variable in [config.md](config.md)'s table (`ACCEPT_KEYWORDS`, `ACCEPT_LICENSE`, `FEATURES`, `USE`, `DISTDIR`, `PORTAGE_TMPDIR`, `PORTAGE_LOGDIR`, `GENTOO_MIRRORS`, `MAKEOPTS`, `EMERGE_DEFAULT_OPTS`, `http_proxy`, `https_proxy`).
- `package.mask`, `package.unmask`, `package.accept_keywords`, `package.use`, `package.env`, `package.license`.
- `world`, `world_sets`, each file under `sets/`.
- Tag vocabulary is open: tags are free strings matching text-state.md (`[A-Za-z0-9-]+`), not a closed enum, except `favorite` which is a known chip.
- Notes: `text`, unbound length, UI may cap the field.
- Hook points: one schema row per candidate in [hooks.md](hooks.md), with `status` of `candidate`. The app shows only rows the running getter marks `exposed`. That list is not final.

`description_i18n` keys are stable. The Flutter app owns the catalogs. Adding a variable means adding a key; missing catalogs fall back to the variable name, not to a getter-supplied sentence.

## 2. Structured edits

All of these take `base_hash`, the hash getter returned for that file on the last read. If the file on disk differs, the response is `config.conflict` and the body is not written. The app reloads and asks the user to retry. Getter does not merge.

| Method | Params | Effect |
| --- | --- | --- |
| `config.classify` | `{ "paths": [string] \| null }` | One `simple` or `advanced` mode per file. Null lists the user config files. |
| `config.get` | `{ "name": string, "atom": string \| null }` | Effective value and which file each layer came from, plus that file's mode. |
| `config.set` | `{ "name", "atom": string \| null, "value", "base_hash" }` | Rewrite a simple file only. Default file is `make.conf.lua`. Per-package writes the `package.env` env file. |
| `config.list_entries` | `{ "file": "package.mask" \| "world" \| "sets/<name>" \| ... }` | Entries in file order, with line numbers, tags, and notes. The file's mode is included. |
| `atom.add` | `{ "file", "atom", "base_hash" }` | Append the atom. Does not sort. |
| `atom.remove` | `{ "file", "atom", "line": number, "base_hash" }` | Remove that line and its contiguous structured comment. `line` picks which duplicate. |
| `sets.add` | `{ "set", "atom", "base_hash" }` | Append to `etc/portage/sets/<set>`. Creates the file with no header if needed. |
| `sets.remove` | `{ "set", "atom", "line", "base_hash" }` | Same as `atom.remove`. |
| `world_sets.add` / `world_sets.remove` | `{ "set", "base_hash" }` | `@name` line in `world_sets`. |
| `tags.set` | `{ "file", "line", "tags": [string], "base_hash" }` | Rewrite only the `# tags:` line above that atom. |
| `notes.set` | `{ "file", "line", "text", "base_hash" }` | Rewrite the contiguous `# note:` lines. |
| `hooks.list` | `{}` | Functions found in `bashrc.lua` and late env files: name, phase, file, line, `enabled`. |
| `hooks.set_enabled` | `{ "file", "function", "enabled", "base_hash" }` | See U1. |
| `file.read` | `{ "path" }` | Bytes, hash, and `mode`. For the editor. |
| `file.write` | `{ "path", "bytes", "base_hash" }` | Editor Save. Runs the format, syntax, and semantic pipeline, then writes. |

Lossless rules, same as text-state.md:

- Do not reorder lines. Save does reformat Lua to the canonical style; it does not reorder statements.
- Preserve comment text. Classification ignores comments and does not write. Save keeps them.
- Structured edits run only when `config.classify` says `simple` for every file they would write. Otherwise the response is `config.advanced` and the body is unchanged.
- `DISTDIR = "/data/getter/var/cache/distfiles"` and `FEATURES = { "userpriv" }` match the make.conf template. `DISTDIR = base .. "/distfiles"`, `FEATURES = default_features()`, an unknown name, or an `if` do not, and the whole file is advanced.
- Validation errors are per field when the file is simple: `{ "name" or "line", "code", "message_i18n", "args" }`. The file is unchanged. Examples: `atom.ambiguous_version`, `atom.unknown_repo`, `keyword.unknown`, `features.unknown` (warning, not a hard error, matching `unknown-features-warn`). An advanced file does not produce per-field errors for the form; the form is not shown.

`config.get` returns the stacked value and the origin:

```json
{
  "name": "ACCEPT_KEYWORDS",
  "effective": ["stable"],
  "layers": [
    { "layer": "globals", "value": ["stable"], "path": "usr/share/getter/make.globals.lua", "mode": "simple" },
    { "layer": "make.conf", "value": null, "path": "etc/portage/make.conf.lua", "mode": "advanced" }
  ]
}
```

The form edits `make.conf.lua`, or the `package.env` env file when an atom is in scope, and only when that file is `simple`. It does not edit shipped `make.globals.lua`. If the user file is `advanced`, `config.get` still returns the effective value for display elsewhere, and this screen shows the card instead of the control.

## 3. Editor

The editor is for the fallback and for people who want the file. It is not the primary UI.

Getter RPCs, minimal and not a full LSP:

| Method | Params | Result |
| --- | --- | --- |
| `editor.complete` | `{ "path", "line", "column" }` | Items: `{ "label", "kind": "variable" \| "enum" \| "atom" \| "hook" \| "api", "detail_i18n", "insert" }` |
| `editor.hover` | `{ "path", "line", "column" }` | `{ "title", "description_i18n" }` or null |
| `editor.diagnostics` | `{ "path", "bytes" }` | `{ "line", "column", "end_line", "end_column", "severity": "error" \| "warning", "message_i18n", "args" }` |

Completion includes: config variable names, enum tokens for the variable under the cursor, package ids from repositories, atom operators, hook function names from the candidate list, and the host API names hooks are allowed to call (`ctx:log`, `ctx:abort`, `ctx:host`). Diagnostics are the same parse errors the config pass and the atom parser already produce. The app does not ship a second Lua parser as the source of truth. Highlighting is local. Meaning is getter's.

### Flutter libraries

Surveyed from pub.dev (package pages, not a trial integration):

| Package | What it is | Lua | Fit |
| --- | --- | --- | --- |
| [`re_editor`](https://pub.dev/packages/re_editor) 0.10 | A code editor widget (not a `TextField`). Large files, line numbers, folding, search, completion UI. Highlighting via `re_highlight`, which has a Lua grammar. The authors say completion is not IDE analysis; the app supplies the items. | Yes, through `re_highlight` | Primary recommendation. |
| [`flutter_code_editor`](https://pub.dev/packages/flutter_code_editor) 0.3 | `TextField`-based field. Highlighting via the `highlight` package (Lua is one of its languages). Completion and an `Analyzer` seam exist. Folding is supported for Dart, Go, Java, Python, and Scala, not listed for Lua. Analysis is marked experimental. | Highlighting yes; folding not listed | Fallback if a `TextField` controller is easier to embed. |
| `highlight` / `flutter_highlight` | Highlighter only. | Yes | Not an editor. Do not use it as the editor. |

Recommendation: `re_editor` plus `re_highlight`'s Lua mode for drawing, and `editor.complete` / `editor.diagnostics` for items and underlines. The package already expects the app to provide completion. That matches "getter owns the meaning". Use `flutter_code_editor` only if embedding `re_editor` blocks the first Flutter milestone; its `Analyzer` type is a place to plug `editor.diagnostics`, with the Lua-folding gap accepted.

The editor opens from an advanced card or from a hook row. Save calls `file.write` with `base_hash`. A conflict reloads the buffer and keeps the user's text in a side buffer rather than dropping it. After a successful save, the app calls `config.classify` again.

## 4. Thumb mappings

These are the forms, not new file formats.

**Pin a version.** Package screen, version picker. Choosing `1.20.0` for `android/app/org.fdroid.fdroid` asks getter to ensure `package.mask` contains the two Portage lines from text-state.md:

```text
<android/app/org.fdroid.fdroid-1.20.0
>android/app/org.fdroid.fdroid-1.20.0
```

Clearing the pin removes those two lines and no others. If `package.mask` is advanced, there is no picker. The card opens the editor on that file.

**Mask / unmask.** A version row has a mask switch. On writes that atom into `package.mask`. Off removes that line. Unmask is a second switch that writes `package.unmask`. The subtitle shows the atom the switch will write (`>=…` from a picker, default `=` for one version).

**Repository priority.** A reorderable list of `repos.conf` sections, shown only when that file is simple. Dropping a row rewrites `priority` integers so the visual top has the highest number (Portage: higher wins). `local` / `official` / `autogen` stay the section names. Dragging does not rewrite `location` or `sync-uri`. An advanced `repos.conf` is the card, not a list that skips some sections.

**World, sets, tags.** The package page shows set membership as chips. Add opens a dialog: existing set or a new name, which becomes `sets/<name>` and, if the user says "part of world", an `@name` line in `world_sets`. Tags are chips on the world line. "Add tag" is an input dialog, then `tags.set`. `favorite` is one of those chips, pre-labeled.

**Notes.** One text field under the chips. Empty clears the `# note:` lines. `notes.set`.

**Hooks.** Always the editor, never a simple form. A list of exposed phases may still name the function and the file. The only action on the row is "Open in editor" at that line. A switch that rewrites the file from the form is not part of this screen (U1 remains an editor-side question). The app does not hide phases still marked `candidate` unless getter's schema says `exposed`.

**Channels and features.** `ACCEPT_KEYWORDS` and `FEATURES` are chips driven by `config.set` on `make.conf.lua` when that file is simple. A per-package override is the same chips with the package atom, writing the `package.env` env file, and only when that file is simple. An advanced file is the card.

**Concurrency.** A slider bound to `MAKEOPTS` `-jN`.

**Mirrors and proxy.** `GENTOO_MIRRORS` as chips of URLs. Proxy as two text fields (`http_proxy`, `https_proxy`).

## Ownership

The app renders schema and sends edits. Getter parses, validates, locks, and writes. Two clients use the same RPCs. A thumb change and an editor save share `base_hash`, so they conflict instead of clobbering.

## Open questions for the owner

Simple versus advanced is decided above (whole file, template match after an in-memory format, comments ignored, hooks always the editor). The Save pipeline is decided above too (format, then parse, then semantic check, then atomic write). Canonical Lua style (U8) is decided above. None of these are in this list.

- **U1.** How a hook switch disables a function without deleting user Lua. Recommendation: a full-line comment `-- getter-hook: disabled` immediately above the function. Removing the comment re-enables it. Other comments stay. Reject a sidecar JSON file.
- **U2.** Hash algorithm for `base_hash`. Recommendation: SHA-256 of the file bytes.
- **U3.** Whether `file.write` may create files outside `etc/portage`, `etc/permissions`, `var/lib/portage`, and `etc/portage/env`. Recommendation: no.
- **U4.** Tag chip list: free text only, or also a suggested set (`favorite`, and set names). Recommendation: free text plus suggestions, not a closed enum.
- **U5.** `re_editor` versus `flutter_code_editor` if the first Flutter milestone cannot take the dependency. Recommendation remains `re_editor`.
- **U6.** i18n catalog location. Recommendation: the app repository, keys stable in this schema, getter never returns display strings.
- **U7.** Sliders for `MAKEOPTS`: max 16 is a UI default. Recommendation: schema `range.max` is 16 and the field still accepts a hand-written `-j32`.
