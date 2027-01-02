-- GNU Savannah & arbitrary self-hosted Savane Releases provider over generic getter.http + getter.cache.
--
-- Supports:
--   - GNU Savannah:     https://download.savannah.gnu.org/releases/{project}/
--   - Non-GNU Savannah: https://download.savannah.nongnu.org/releases/{project}/
--   - Self-hosted Savane instances via spec.host or spec.download_base_url,
--     with host-scoped token auth (savannah.host.<seg>.token).

local checksums = require("luaclass.checksums")
local release_assets = require("luaclass.release_assets")
local http_cache = require("luaclass.http_cache")

local savannah_releases = {}

local CACHE_VERSION = "savannah-releases-v1"

local ARCHIVE_EXTENSIONS = {
  ".tar.gz",
  ".tar.xz",
  ".tar.bz2",
  ".tar.zst",
  ".tgz",
  ".txz",
  ".zip",
  ".apk",
  ".appimage",
  ".deb",
  ".rpm",
  ".exe",
  ".dmg",
  ".msi",
}

local function trim_trailing_slash(s)
  return (string.gsub(s, "/+$", ""))
end

local function non_empty_string(v)
  if type(v) == "string" and v ~= "" then
    return v
  end
  return nil
end

local function extract_host(url)
  return non_empty_string(string.match(string.lower(url or ""), "^https?://([^/:?#]+)"))
end

local function is_official_savannah_or_loopback(host)
  if not non_empty_string(host) then
    return true
  end
  return host == "savannah.gnu.org"
    or host == "savannah.nongnu.org"
    or host == "download.savannah.gnu.org"
    or host == "download.savannah.nongnu.org"
    or host == "localhost"
    or host == "[::1]"
    or string.match(host, "^127%.%d+%.%d+%.%d+$") ~= nil
end

local function resolve_secret_ref(url)
  local host = extract_host(url)
  if host ~= nil and not is_official_savannah_or_loopback(host) then
    if
      type(getter) == "table"
      and type(getter.secrets) == "table"
      and type(getter.secrets.host_ref) == "function"
    then
      local scoped = getter.secrets.host_ref("savannah", host, "token")
      if non_empty_string(scoped) then
        return scoped
      end
    end
    local seg = "h_" .. string.gsub(string.gsub(host, "%.", "__"), "[^a-z0-9_]", "_")
    return "savannah.host." .. seg .. ".token"
  end
  return "savannah.token"
end

local function has_secret(secret_ref)
  if
    type(getter_builtin) == "table"
    and type(getter_builtin.secrets) == "table"
    and type(getter_builtin.secrets.has) == "function"
  then
    return getter_builtin.secrets.has(secret_ref) == true
  end
  if
    type(getter) == "table"
    and type(getter.secrets) == "table"
    and type(getter.secrets.has) == "function"
  then
    return getter.secrets.has(secret_ref) == true
  end
  return false
end

local function is_archive_name(name)
  local lower = string.lower(name or "")
  for _, ext in ipairs(ARCHIVE_EXTENSIONS) do
    if string.sub(lower, -#ext) == ext then
      return true
    end
  end
  return false
end

local function is_apk_filename(name)
  return type(name) == "string" and string.sub(string.lower(name), -4) == ".apk"
end

local function regex_matches(pattern, text)
  if
    type(getter) == "table"
    and type(getter.regex) == "table"
    and type(getter.regex.is_match) == "function"
  then
    return getter.regex.is_match(pattern, text)
  end
  return string.find(text, pattern) ~= nil
end

local function asset_matches(name, filter)
  if not non_empty_string(name) then
    return false
  end
  -- apk_only no longer drops assets: unidentified assets stay available
  -- for manual selection; automatic selection only picks identified APKs.
  if non_empty_string(filter.include) and not regex_matches(filter.include, name) then
    return false
  end
  if non_empty_string(filter.exclude) and regex_matches(filter.exclude, name) then
    return false
  end
  return true
end

local function strip_archive_ext(name)
  local s, n = string.gsub(name or "", "%.[tT][aA][rR]%.[a-zA-Z0-9]+$", "")
  if n == 0 then
    s = string.gsub(s, "%.[a-zA-Z][a-zA-Z0-9]*$", "")
  end
  return s
end

local function extract_version(name)
  local clean = strip_archive_ext(name)
  return string.match(clean, "[vV]?(%d+%.%d+%.%d+[%-%w]*)")
    or string.match(clean, "[vV]?(%d+%.%d+)")
end

local function parse_directory_index(body)
  local entries = {}
  local seen = {}
  for href in string.gmatch(body or "", "href=[\"']([^\"']+)[\"']") do
    local clean = string.match(href, "^([^?#]+)") or href
    if clean ~= "../" and clean ~= "/" and not string.match(clean, "/$") then
      local name = non_empty_string(string.match(clean, "/([^/]+)$")) or clean
      if (is_archive_name(name) or checksums.is_checksum_asset_name(name)) and not seen[name] then
        seen[name] = true
        entries[#entries + 1] = {
          name = name,
          href = clean,
          version = extract_version(name) or "latest",
        }
      end
    end
  end
  return entries
end

local function resolve_href(dir_url, href)
  if string.match(href, "^https?://") then
    return href
  end
  if string.sub(href, 1, 1) == "/" then
    local origin = string.match(dir_url, "^(https?://[^/]+)") or ""
    return origin .. href
  end
  return trim_trailing_slash(dir_url) .. "/" .. href
end

function savannah_releases.release_candidates(spec)
  if type(spec) ~= "table" then
    error("savannah_releases.release_candidates expects a table")
  end
  local project = non_empty_string(spec.project) or non_empty_string(spec.repo)
  if project == nil then
    error("savannah_releases requires non-empty string field 'project'")
  end

  local dir_url
  if non_empty_string(spec.download_base_url) then
    local base = trim_trailing_slash(spec.download_base_url)
    dir_url = base .. "/" .. project .. "/"
  elseif non_empty_string(spec.host) then
    local h = trim_trailing_slash(spec.host)
    local base = string.match(h, "^https?://") and h or ("https://" .. h)
    dir_url = base .. "/releases/" .. project .. "/"
  else
    local group = string.lower(non_empty_string(spec.group) or "gnu")
    local host = (group == "nongnu") and "download.savannah.nongnu.org"
      or "download.savannah.gnu.org"
    dir_url = "https://" .. host .. "/releases/" .. project .. "/"
  end

  local secret_ref = resolve_secret_ref(dir_url)
  local is_private = spec.private == true or spec.visibility == "private"
  local skip_mirror = has_secret(secret_ref) or is_private

  local asset_spec = type(spec.asset) == "table" and spec.asset or {}
  local asset_filter = {
    include = non_empty_string(asset_spec.include) or non_empty_string(spec.asset_include),
    exclude = non_empty_string(asset_spec.exclude) or non_empty_string(spec.asset_exclude),
    apk_only = spec.apk_only == true,
  }

  local cache_key = "savannah:" .. CACHE_VERSION .. ":dir:" .. dir_url
  local fetched = http_cache.fetch({
    cache_key = cache_key,
    provider = "savannah",
    url = dir_url,
    headers = {
      ["Accept"] = "text/html, */*",
      ["User-Agent"] = "UpgradeAll-getter",
    },
    auth_secret = secret_ref,
    permission_id = "savannah",
    use_builtin_http = skip_mirror,
    check_permission = true,
    parse = parse_directory_index,
  })

  local entries = type(fetched.value) == "table" and fetched.value or {}
  local checksum_entries = {}
  for _, entry in ipairs(entries) do
    if type(entry) == "table" and non_empty_string(entry.name) and non_empty_string(entry.href) then
      checksum_entries[#checksum_entries + 1] = {
        name = entry.name,
        url = resolve_href(dir_url, entry.href),
      }
    end
  end
  local by_version = {}
  local version_order = {}
  -- Directory listings are usually oldest-first; iterate in reverse for newest-first.
  for i = #entries, 1, -1 do
    local entry = entries[i]
    if
      type(entry) == "table"
      and not checksums.is_checksum_asset_name(entry.name)
      and asset_matches(entry.name, asset_filter)
    then
      local ver = non_empty_string(entry.version) or "latest"
      if by_version[ver] == nil then
        by_version[ver] = {}
        version_order[#version_order + 1] = ver
      end
      by_version[ver][#by_version[ver] + 1] = {
        name = entry.name,
        url = resolve_href(dir_url, entry.href),
        file_name = entry.name,
        checksum_url = checksums.find_checksum_url(checksum_entries, entry.name),
      }
    end
  end

  local candidates = {}
  if asset_filter.apk_only then
    for _, ver in ipairs(version_order) do
      release_assets.mark_non_apk_manual_only(by_version[ver])
    end
  end
  for _, ver in ipairs(version_order) do
    candidates[#candidates + 1] = {
      version = ver,
      source = "savannah",
      artifacts = release_assets.order_apk_first(by_version[ver]),
    }
  end

  local envelope = {
    provider = "savannah",
    request = "releases",
    owner = non_empty_string(spec.group) or "gnu",
    repo = project,
    cache_key = cache_key,
    source = fetched.source,
    revalidated = fetched.revalidated == true,
    candidates = #candidates > 0 and candidates or nil,
    diagnostics = fetched.diagnostics or {},
  }
  if
    type(getter) == "table"
    and type(getter.provider) == "table"
    and type(getter.provider.record_call) == "function"
  then
    getter.provider.record_call(envelope)
  end
  return envelope
end

return savannah_releases
