# Configuration

Core design implemented on `master` (pure Lua sandboxed loader for `make.globals.lua`, profile `make.defaults.lua`/`make.defaults/`, `make.conf.lua`/`make.conf/`, `package.env`, and early `env/<name>.lua`; incremental stacking with `-token`/`-*` and fixed `USE_ORDER`; `config.get` RPC/CLI; `config-ui.md` formatter and RPCs; idempotent legacy `downloads/` copy migration; `startup.rs` `ACCEPT_KEYWORDS` C5 channel filtering; `DISTDIR` staging in `download.rs`/`app.rs` with read-only legacy fallback for in-flight task artifacts; uncapped **U7** `MAKEOPTS` batch concurrency helper; **C2** `GENTOO_MIRRORS` / `github` mirror-group download-time expansion; and `PORTAGE_LOGDIR` persistence for hook and download logs).

Getter's configuration is Portage's configuration, written as Lua assignments instead of bash assignments. Paths, incremental lists, file-or-directory stacking, and the split between early `package.env` and late bashrc match Portage. The only deliberate substitution is the language of the file: Lua values, not shell words. Package definitions stay Lua as well; that is the other allowed divergence, and it is already the product.

Variable *meanings* that do not exist in Portage (channels, a GitHub accelerator, download concurrency) are named in the open questions. They are not new syntax.

Sources:

- [Portage `make.conf(5)`](https://dev.gentoo.org/~zmedico/portage/doc/man/make.conf.5.html) (Nov 2021): file format, `make.conf` as a directory, lookup order, incremental variables (`USE`, `ACCEPT_KEYWORDS`, `ACCEPT_LICENSE`, `FEATURES`), `DISTDIR`, `PORTAGE_TMPDIR`, `GENTOO_MIRRORS`, `FETCHCOMMAND`, `RESUMECOMMAND`, `EMERGE_DEFAULT_OPTS`, `PORTAGE_LOGDIR`, `MAKEOPTS`, `USE_ORDER`.
- [Portage `portage(5)`](https://dev.gentoo.org/~zmedico/portage/doc/man/portage.5.html): `package.env` versus `/etc/portage/env/` bashrc files, `package.use`, `package.accept_keywords`, `package.license`.
- [Gentoo wiki, `/etc/portage/bashrc`](https://wiki.gentoo.org/wiki//etc/portage/bashrc): bashrc may set variables and define hooks, and it is the wrong layer for `FEATURES`.

State files are [text-state.md](text-state.md). Phase hooks are [hooks.md](hooks.md). Forms over this schema are [config-ui.md](config-ui.md).

## What Portage does

`make.conf(5)`:

- `/etc/portage/make.conf` is a list of `NAME=value` pairs in a small shell subset (`shlex`: quotes and `${var}`, not arrays).
- If `make.conf` is a directory, every file in it is sorted lexically and summed as one file.
- `/etc/portage/make.conf` overrides `/etc/make.conf` when both exist. Getter has one data directory, so only `{data-dir}/etc/portage/make.conf.lua` exists.
- Non-incremental lookup, first hit wins: process environment, then `make.conf`, then `/usr/share/portage/config/make.globals`, then the profile `make.defaults`.
- Incremental variables are stacked, not replaced. `make.conf(5)` states they propagate from the profile `make.defaults`, to `make.globals`, to `make.conf`, to the environment. A token prefixed with `-` removes that token. `-*` clears the stack. `USE="-*"`, `ACCEPT_KEYWORDS`, `ACCEPT_LICENSE`, and `FEATURES` are the ones getter copies.
- `USE_ORDER` defaults to `env:pkg:conf:defaults:pkginternal:features:repo:env.d`. Precedence decreases left to right: the environment overrides `package.use` (`pkg`), which overrides `make.conf` (`conf`), which overrides profile defaults. Getter copies this string and this order for `USE` only.

`portage(5)`:

- `package.env` is one atom per line plus the names of files in `/etc/portage/env/`. Those files are `make.conf` syntax and are read **early**. They are the per-package override of `make.conf`.
- Files at `/etc/portage/env/${CATEGORY}/${PN}` (and the slot, `P`, and `PF` variants) are bashrc. They are sourced **late**, after `/etc/portage/bashrc`, once per phase. Setting `FEATURES` or `INSTALL_MASK` there does not work. Use `package.env` for variables.

bashrc's "full bash" is two jobs at once: assignments and functions. Getter keeps both jobs and does not pretend they are the same pass. See "One file, two passes" below.

## Files

```text
{data-dir}/usr/share/getter/make.globals.lua          # shipped defaults, like make.globals
{data-dir}/etc/portage/profile/make.defaults.lua      # optional user profile; may be a directory
{data-dir}/etc/portage/make.conf.lua                  # or make.conf/ as a directory of *.lua
{data-dir}/etc/portage/package.env                    # atoms -> env file names
{data-dir}/etc/portage/env/<name>.lua                 # early, make.conf-shaped, named by package.env
{data-dir}/etc/portage/bashrc.lua                     # late, every phase; hooks.md
{data-dir}/etc/portage/env/<package-id>.lua           # late per-package bashrc; hooks.md
```

The shipped `make.globals.lua` is installed with getter, not edited by the thumb UI. A profile `make.defaults.lua` is the Portage profile layer. Getter ships an empty profile until one is added. Directory form, for `make.conf/` and for a profile directory: lexical file name order, summed, same rule as `make.conf(5)` and `portage(5)`.

`repos.conf` priority stays in `repos.conf`. It is not a `make.conf` variable. `make.conf(5)` already deprecated `PORTDIR` in favor of `repos.conf`.

## Lua shape

Assignments, because that is what `make.conf` is:

```lua
-- etc/portage/make.conf.lua
ACCEPT_KEYWORDS = "stable"
ACCEPT_LICENSE = "*"
FEATURES = "userpriv"
DISTDIR = "/data/getter/var/cache/distfiles"
PORTAGE_TMPDIR = "/data/getter/var/tmp"
PORTAGE_LOGDIR = "/data/getter/var/log/portage"
GENTOO_MIRRORS = "https://mirror.example/distfiles"
MAKEOPTS = "-j4"
EMERGE_DEFAULT_OPTS = ""
```

A Lua array is accepted as sugar and normalized to the Portage token string before stacking: `FEATURES = { "userpriv", "-test" }` is `FEATURES = "userpriv -test"`. The text on disk is left as the user wrote it. That array is part of the simple template in [config-ui.md](config-ui.md). A string concatenation, a call, or an unknown name is not.

Unknown `FEATURES` tokens warn, matching `unknown-features-warn`. An unknown *variable* in a user file does not fail the load. It does take the whole file out of the simple form. See the decided rule in [config-ui.md](config-ui.md).

### One file, two passes

A file may contain assignments and function definitions, the way bashrc contains both.

- The **config pass** loads the file in the pure sandbox below. If the file matches its preset template, the assignments are the configuration. If it does not, getter still runs the chunk so the user's logic takes effect, and the simple form for that file is not shown.
- The **hook pass** loads function definitions only. It does not run them during configuration. [hooks.md](hooks.md) runs them at the phase. Hook files are never a simple form.

`package.env` files are config-pass only. Defining a function in a file that `package.env` names does not make a per-field form. The file is advanced, and the function is not a hook. Put hooks in `bashrc.lua` or `env/<package-id>.lua`.

## Sandbox

The config pass is pure.

- No `io`, `os`, `debug`, `package`, `require`, `dofile`, `load`, `loadfile`, or getter host APIs.
- No network and no clock. `os.time` and `math.random` are absent, so two loads of the same bytes return the same table.
- The simple template is literal assignments only. Concatenation, calls, and arithmetic are outside that template, so the file is advanced in the UI. They are still allowed when the chunk runs, as long as they stay inside this sandbox. Classification formats a copy in memory first, so indentation alone is not advanced. Only Save writes that format back. See [config-ui.md](config-ui.md).
- A call, a loop, or a read of anything outside the config environment does not get a per-value editor. The whole file is advanced. See [config-ui.md](config-ui.md).
- The hook pass is a different loader. It may define functions. It still has no I/O of its own; host calls happen only when a phase runs, and then the permission checks in [hooks.md](hooks.md) apply.

Failure to load is a parse error: file path, line, and message. The rest of the stack is not applied on top of a broken file. The UI surfaces that as a file-level error, not as an empty form.

## Incremental lists

For `FEATURES`, `USE`, `ACCEPT_KEYWORDS`, and `ACCEPT_LICENSE`:

1. Start from the profile `make.defaults.lua` (empty if there is no profile).
2. Stack `make.globals.lua`.
3. Stack `make.conf.lua` (or the lexical sum of `make.conf/`).
4. If a package is in scope, stack each `env/<name>.lua` named on its `package.env` lines, in file order, then lexical order when `package.env` is a directory.
5. Stack the process environment if that variable is set there.

At each layer, split the value on whitespace. Append tokens. `-token` removes one earlier token. `-*` drops the whole accumulation, then later tokens in the same string are appended. This is `make.conf(5)`.

`USE` then follows `USE_ORDER`. Getter implements the same labels it can actually fill:

| Label | Source |
| --- | --- |
| `env` | process environment |
| `pkg` | `package.use` |
| `conf` | shipped globals, profile, `make.conf`, and `package.env` |
| `defaults` | profile `make.defaults.lua` only; the label stays so the string matches Portage |
| `pkginternal` | empty; no flag names are defined |
| `features` | empty; `src_test` is not exposed, and `FEATURES` cannot weaken Manifest checks |
| `repo` | empty until a repository ships a profile |
| `env.d` | empty; getter has no `/etc/env.d` |

Users cannot change `USE_ORDER`. `make.conf(5)` says the same.

Non-incremental variables (`DISTDIR`, `PORTAGE_TMPDIR`, `PORTAGE_LOGDIR`, `MAKEOPTS`, `EMERGE_DEFAULT_OPTS`, `GENTOO_MIRRORS`, proxy strings): a later layer replaces the value only when it sets one. An unset layer does not clear the earlier value. The search order for "who wins" is the reverse of the stack: environment, then `package.env`, then `make.conf`, then `make.globals`, then the profile. That is the `make.conf(5)` non-incremental lookup with `package.env` inserted as a per-package `make.conf`.

## Which getter setting is which variable

Shipped `make.globals.lua` (illustrative defaults, not a commitment of path layout beyond [text-state.md](text-state.md)):

```lua
ACCEPT_KEYWORDS = "stable"
ACCEPT_LICENSE = "*"
FEATURES = "userpriv"
DISTDIR = ""          -- empty means {data-dir}/var/cache/distfiles
PORTAGE_TMPDIR = ""   -- empty means {data-dir}/var/tmp
PORTAGE_LOGDIR = ""   -- empty means {data-dir}/var/log/portage
GENTOO_MIRRORS = ""
MAKEOPTS = "-j4"
EMERGE_DEFAULT_OPTS = ""
http_proxy = ""
https_proxy = ""
```

| Getter need | Portage variable | Notes |
| --- | --- | --- |
| Download directory | `DISTDIR` | Empty inherits `{data-dir}/var/cache/distfiles`. If `downloads/` exists and `var/cache/distfiles` does not, migration sets `DISTDIR` to `downloads/`. |
| Work / temp directory | `PORTAGE_TMPDIR` | |
| Logs | `PORTAGE_LOGDIR` | |
| Mirror base URLs | `GENTOO_MIRRORS` | Space-separated URIs, as `make.conf(5)`. |
| GitHub accelerator and similar | `/etc/portage/mirrors` groups `github` (prefix style: `<mirror>/<original url>`) and `github-origin` (origin replacement: the mirror replaces `https://github.com`) | Not a new variable. The groups do not replace Lua URL rewriting. Only `http`/`https` entries are used, each mirror host needs `network:host:<mirror_host>`, a failing mirror falls back to the next candidate and finally direct `github.com`, and `github.pat` is only sent to `https://github.com` / `https://api.github.com`. |
| Fetch via a shell pipeline | `FETCHCOMMAND`, `RESUMECOMMAND` | Stored as opaque strings. Never executed. Downloads use getter's HTTP client. |
| Parallel downloads | `MAKEOPTS` | `-jN` is download concurrency. Other tokens are kept and ignored. `EMERGE_DEFAULT_OPTS` is stored and not interpreted until the CLI grows those flags. |
| HTTPS trust priority | `TLS_CERT_PRIORITY` | `system` (default) prefers the OS trust store, `builtin` prefers the bundled Mozilla roots. The other source is used only when the preferred one is unavailable, never after a certificate is rejected. |
| Extra HTTPS CAs for getter | `TLS_EXTRA_CA_CERTS` | Paths of CA certificate files (PEM, possibly a bundle, or DER) that getter trusts in addition to the source chosen by `TLS_CERT_PRIORITY`, under both `system` and `builtin`. Space-separated string, or a Lua array of paths (array items may contain spaces). Relative paths are resolved against the data dir. Both settings are process-wide and are read from the profile, globals, `make.conf` and environment layers (not `package.env`). They are applied from the data dir by startup, by every CLI command and JSON-RPC request, and re-read before each HTTPS client is built, so runtime changes apply without a restart. A missing, unreadable or invalid file is reported as a startup diagnostic (`config.tls_extra_ca_certs_invalid`) without aborting startup; HTTPS connections then fail with that message rather than ignoring the setting. |
| Proxy | `http_proxy`, `https_proxy` | Portage reads these from the environment. Getter also accepts them in `make.conf.lua`. Environment still wins. |
| Channels | `ACCEPT_KEYWORDS` | Tokens: `stable` (default), `~beta`, `~prerelease` (separate from `~beta`), `**`, and `-*`. `live` is its own channel, not a keyword alias. |
| Per-package channel | `package.accept_keywords` | Same tokens. See text-state.md. |
| Licenses | `ACCEPT_LICENSE`, `package.license` | Default `*` until a package declares a license. Groups use `@NAME`, plus `*` and `-*`. |
| Feature switches | `FEATURES` | Tokens: `userpriv` (always on; `-userpriv` is ignored and warned), `test` (reserved; `src_test` is not exposed), `unknown-features-warn`. `FEATURES` cannot weaken Manifest verification. A pure local package is not required to have a Manifest. |
| Package flags | `USE`, `package.use` | No flag names are defined. |
| Repository priority | `repos.conf` `priority` | Not a make.conf variable. Drag-reorder in the UI rewrites `repos.conf`. |
| Default repository | `repos.conf` `[DEFAULT] main-repo` | Same. |

`userpriv` is forced on because the kernel does not gain privilege and does not call platform APIs. The token exists so a Portage `FEATURES` string still parses.

## package.env

`portage(5)` format, no inline comments:

```text
# etc/portage/package.env
android/app/org.fdroid.fdroid fdroid
android/com.example ~prerelease-off
```

```lua
-- etc/portage/env/fdroid.lua
ACCEPT_KEYWORDS = "~prerelease"
```

```lua
-- etc/portage/env/prerelease-off.lua
ACCEPT_KEYWORDS = "-~prerelease"
```

The atom is the same atom as [text-state.md](text-state.md). Several names on one line stack left to right. A directory `package.env/` is the lexical sum.

Late hook files under `env/<package-id>.lua` are not selected by this file. Mixing the two is a load error, as above.

Stack order, lowest to highest: profile `make.defaults.lua`, shipped `make.globals.lua`, `make.conf.lua`, `package.env`, then the process environment. `USE` also follows `USE_ORDER`.
