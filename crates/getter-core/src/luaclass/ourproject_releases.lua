-- Ourproject.org (FusionForge) Releases provider over generic getter.http + getter.cache.
--
-- Fetches FusionForge File Release System (FRS) listings from:
--   - https://ourproject.org/frs/?group_id={group_id}  (if numeric project/group_id)
--   - https://ourproject.org/projects/{project}/       (discovers /frs/?group_id=... or direct /frs/download.php/ links)

local checksums = require("luaclass.checksums")
local release_assets = require("luaclass.release_assets")
local http_cache = require("luaclass.http_cache")

local ourproject_releases = {}

local DEFAULT_BASE_URL = "https://ourproject.org"
local CACHE_VERSION = "ourproject-releases-v1"

local function trim_trailing_slash(s)
  return (string.gsub(s, "/+$", ""))
end

local function non_empty_string(v)
  if type(v) == "string" and v ~= "" then
    return v
  end
  return nil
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

local function extract_version(text)
  local clean = strip_archive_ext(text)
  return string.match(clean, "[vV]?(%d+%.%d+%.%d+[%-%w]*)")
    or string.match(clean, "[vV]?(%d+%.%d+)")
end

local function resolve_href(base_url, href)
  if string.match(href, "^https?://") then
    return href
  end
  if string.sub(href, 1, 1) == "/" then
    local origin = string.match(base_url, "^(https?://[^/]+)") or base_url
    return origin .. href
  end
  return trim_trailing_slash(base_url) .. "/" .. href
end

local function parse_frs_html(body)
  local items = {}
  local seen = {}
  for href, label in
    string.gmatch(body or "", "href=[\"']([^\"']*/frs/download%.php/[^\"']+)[\"'][^>]*>([^<]*)<")
  do
    local clean_href = string.gsub(href, "&amp;", "&")
    if not seen[clean_href] then
      seen[clean_href] = true
      local trimmed_label = string.match(label or "", "^%s*(.-)%s*$")
      local fname = non_empty_string(trimmed_label)
        or non_empty_string(string.match(clean_href, "/([^/?#]+)$"))
        or clean_href
      local ver = extract_version(fname) or extract_version(clean_href) or "latest"
      items[#items + 1] = {
        name = fname,
        href = clean_href,
        version = ver,
      }
    end
  end
  local frs_link = string.match(body or "", "href=[\"']([^\"']*/frs/%?group_id=%d+[^\"']*)[\"']")
  return {
    items = items,
    frs_link = frs_link and string.gsub(frs_link, "&amp;", "&") or nil,
  }
end

function ourproject_releases.release_candidates(spec)
  if type(spec) ~= "table" then
    error("ourproject_releases.release_candidates expects a table")
  end
  local project = non_empty_string(spec.project) or non_empty_string(spec.repo)
  if project == nil then
    error("ourproject_releases requires non-empty string field 'project'")
  end

  local base_url = DEFAULT_BASE_URL
  if non_empty_string(spec.base_url) then
    base_url = trim_trailing_slash(spec.base_url)
  elseif non_empty_string(spec.host) then
    local h = trim_trailing_slash(spec.host)
    base_url = string.match(h, "^https?://") and h or ("https://" .. h)
  end

  local asset_spec = type(spec.asset) == "table" and spec.asset or {}
  local asset_filter = {
    include = non_empty_string(asset_spec.include) or non_empty_string(spec.asset_include),
    exclude = non_empty_string(asset_spec.exclude) or non_empty_string(spec.asset_exclude),
    apk_only = spec.apk_only == true,
  }

  local initial_url
  if string.match(project, "^%d+$") then
    initial_url = base_url .. "/frs/?group_id=" .. project
  else
    initial_url = base_url .. "/projects/" .. project .. "/"
  end

  local cache_key = "ourproject:" .. CACHE_VERSION .. ":frs:" .. initial_url
  local fetched = http_cache.fetch({
    cache_key = cache_key,
    provider = "ourproject",
    url = initial_url,
    headers = {
      ["Accept"] = "text/html, */*",
      ["User-Agent"] = "UpgradeAll-getter",
    },
    permission_id = "ourproject",
    check_permission = true,
    parse = parse_frs_html,
  })

  local parsed = type(fetched.value) == "table" and fetched.value or {}
  local items = type(parsed.items) == "table" and parsed.items or {}
  local source = fetched.source
  local revalidated = fetched.revalidated == true

  -- If the project landing page had no direct download links, follow its FRS link.
  if #items == 0 and non_empty_string(parsed.frs_link) then
    local frs_url = resolve_href(base_url, parsed.frs_link)
    local frs_key = "ourproject:" .. CACHE_VERSION .. ":frs:" .. frs_url
    local frs_fetched = http_cache.fetch({
      cache_key = frs_key,
      provider = "ourproject",
      url = frs_url,
      headers = {
        ["Accept"] = "text/html, */*",
        ["User-Agent"] = "UpgradeAll-getter",
      },
      permission_id = "ourproject",
      check_permission = true,
      parse = parse_frs_html,
    })
    local frs_parsed = type(frs_fetched.value) == "table" and frs_fetched.value or {}
    items = type(frs_parsed.items) == "table" and frs_parsed.items or {}
    cache_key = frs_key
    source = frs_fetched.source
    revalidated = frs_fetched.revalidated == true
  end

  local checksum_entries = {}
  for _, item in ipairs(items) do
    if type(item) == "table" and non_empty_string(item.name) and non_empty_string(item.href) then
      checksum_entries[#checksum_entries + 1] = {
        name = item.name,
        url = resolve_href(base_url, item.href),
      }
    end
  end
  local by_version = {}
  local version_order = {}
  for _, item in ipairs(items) do
    if type(item) == "table" and asset_matches(item.name, asset_filter) then
      local ver = non_empty_string(item.version) or "latest"
      if by_version[ver] == nil then
        by_version[ver] = {}
        version_order[#version_order + 1] = ver
      end
      by_version[ver][#by_version[ver] + 1] = {
        name = item.name,
        url = resolve_href(base_url, item.href),
        file_name = item.name,
        checksum_url = checksums.find_checksum_url(checksum_entries, item.name),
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
      source = "ourproject",
      artifacts = release_assets.order_apk_first(by_version[ver]),
    }
  end

  local envelope = {
    provider = "ourproject",
    request = "releases",
    owner = project,
    repo = project,
    cache_key = cache_key,
    source = source,
    revalidated = revalidated,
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

return ourproject_releases
