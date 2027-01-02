-- SourceForge Releases provider over generic getter.http + getter.cache.
--
-- Primary:  GET https://sourceforge.net/projects/{project}/rss[?path={path}]
-- Fallback: GET https://sourceforge.net/projects/{project}/best_release.json

local checksums = require("luaclass.checksums")
local release_assets = require("luaclass.release_assets")
local http_cache = require("luaclass.http_cache")

local sourceforge_releases = {}

local DEFAULT_BASE_URL = "https://sourceforge.net"
local CACHE_VERSION = "sourceforge-releases-v1"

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

local function decode_xml_entities(s)
  if type(s) ~= "string" then
    return ""
  end
  local out = string.gsub(s, "&amp;", "&")
  out = string.gsub(out, "&lt;", "<")
  out = string.gsub(out, "&gt;", ">")
  out = string.gsub(out, "&quot;", "\"")
  out = string.gsub(out, "&apos;", "'")
  return out
end

local function strip_cdata(s)
  local inner = string.match(s, "^%s*<!%[CDATA%[(.-)%]%]>%s*$")
  return inner or s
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

local function file_name_from_path(path)
  local clean = string.match(path or "", "^([^?#]+)") or (path or "")
  clean = string.gsub(clean, "/download$", "")
  return non_empty_string(string.match(clean, "/([^/]+)$")) or clean
end

local function parse_rss_items(body)
  local items = {}
  for block in string.gmatch(body or "", "<item>(.-)</item>") do
    local raw_title = string.match(block, "<title>(.-)</title>") or ""
    local title = decode_xml_entities(strip_cdata(raw_title))
    local raw_link = string.match(block, "<link>(.-)</link>") or ""
    local link = decode_xml_entities(strip_cdata(raw_link))
    local media_url = string.match(block, "<media:content[^>]-url=[\"']([^\"']+)[\"']")
    local content_type = string.match(block, "<media:content[^>]-type=[\"']([^\"']+)[\"']")
      or string.match(block, "<enclosure[^>]-type=[\"']([^\"']+)[\"']")
    local raw_description = string.match(block, "<description>(.-)</description>")
    local description = raw_description and decode_xml_entities(strip_cdata(raw_description)) or nil
    local url = non_empty_string(media_url) and decode_xml_entities(media_url)
      or non_empty_string(link)
    if url ~= nil then
      local file_name = file_name_from_path(non_empty_string(title) or url)
      local version = extract_version(title) or extract_version(file_name) or "latest"
      items[#items + 1] = {
        name = file_name,
        url = url,
        version = version,
        content_type = content_type and decode_xml_entities(content_type) or nil,
        description = description,
      }
    end
  end
  return items
end

local function parse_best_release(body)
  local decoded = getter.json.decode(body)
  if type(decoded) ~= "table" then
    error("SourceForge best_release.json must be a JSON object")
  end
  local items = {}
  local seen = {}
  local function add_entry(entry)
    if type(entry) == "table" and non_empty_string(entry.url) then
      if seen[entry.url] then
        return
      end
      seen[entry.url] = true
      local fname = file_name_from_path(non_empty_string(entry.filename) or entry.url)
      local ver = extract_version(entry.filename or "") or extract_version(fname) or "latest"
      items[#items + 1] = {
        name = fname,
        url = entry.url,
        version = ver,
      }
    end
  end
  add_entry(decoded.release)
  if type(decoded.platform_releases) == "table" then
    for _, plat in pairs(decoded.platform_releases) do
      add_entry(plat)
    end
  end
  return items
end

function sourceforge_releases.release_candidates(spec)
  if type(spec) ~= "table" then
    error("sourceforge_releases.release_candidates expects a table")
  end
  local project = non_empty_string(spec.project) or non_empty_string(spec.repo)
  if project == nil then
    error("sourceforge_releases requires non-empty string field 'project'")
  end

  local base_url = trim_trailing_slash(non_empty_string(spec.base_url) or DEFAULT_BASE_URL)
  local asset_spec = type(spec.asset) == "table" and spec.asset or {}
  local asset_filter = {
    include = non_empty_string(asset_spec.include) or non_empty_string(spec.asset_include),
    exclude = non_empty_string(asset_spec.exclude) or non_empty_string(spec.asset_exclude),
    apk_only = spec.apk_only == true,
  }

  local items = {}
  local cache_key
  local source
  local revalidated = false
  local diagnostics = {}

  if spec.prefer_best_release == true then
    local best_url = base_url .. "/projects/" .. project .. "/best_release.json"
    cache_key = "sourceforge:" .. CACHE_VERSION .. ":best:" .. best_url
    local fetched = http_cache.fetch_json({
      cache_key = cache_key,
      provider = "sourceforge",
      url = best_url,
      headers = { ["Accept"] = "application/json", ["User-Agent"] = "UpgradeAll-getter" },
      permission_id = "sourceforge",
      check_permission = true,
      parse = parse_best_release,
    })
    items = type(fetched.value) == "table" and fetched.value or {}
    source = fetched.source
    revalidated = fetched.revalidated == true
    diagnostics = fetched.diagnostics or {}
  else
    local rss_url = base_url .. "/projects/" .. project .. "/rss"
    if non_empty_string(spec.path) then
      rss_url = rss_url .. "?path=" .. spec.path
    end
    cache_key = "sourceforge:" .. CACHE_VERSION .. ":rss:" .. rss_url
    local fetched = http_cache.fetch({
      cache_key = cache_key,
      provider = "sourceforge",
      url = rss_url,
      headers = {
        ["Accept"] = "application/rss+xml, application/xml, text/xml",
        ["User-Agent"] = "UpgradeAll-getter",
      },
      permission_id = "sourceforge",
      check_permission = true,
      parse = parse_rss_items,
    })
    items = type(fetched.value) == "table" and fetched.value or {}
    source = fetched.source
    revalidated = fetched.revalidated == true
    diagnostics = fetched.diagnostics or {}

    if #items == 0 then
      local best_url = base_url .. "/projects/" .. project .. "/best_release.json"
      local best_key = "sourceforge:" .. CACHE_VERSION .. ":best:" .. best_url
      local ok_best, best_fetched = pcall(http_cache.fetch_json, {
        cache_key = best_key,
        provider = "sourceforge",
        url = best_url,
        headers = { ["Accept"] = "application/json", ["User-Agent"] = "UpgradeAll-getter" },
        permission_id = "sourceforge",
        check_permission = true,
        parse = parse_best_release,
      })
      if ok_best and type(best_fetched) == "table" and type(best_fetched.value) == "table" then
        items = best_fetched.value
        cache_key = best_key
        source = best_fetched.source
        revalidated = best_fetched.revalidated == true
      end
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
        url = item.url,
        file_name = item.name,
        content_type = item.content_type,
        checksum_url = checksums.find_checksum_url(items, item.name),
      }
    end
  end
  -- Release notes carried by RSS <description> may link APKs directly.
  local notes_by_version = {}
  for _, item in ipairs(items) do
    if type(item) == "table" and type(item.description) == "string" then
      local ver = non_empty_string(item.version) or "latest"
      notes_by_version[ver] = (notes_by_version[ver] and (notes_by_version[ver] .. "\n") or "")
        .. item.description
    end
  end
  for _, ver in ipairs(version_order) do
    if notes_by_version[ver] ~= nil then
      release_assets.append_changelog_links(by_version[ver], notes_by_version[ver])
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
      source = "sourceforge",
      artifacts = release_assets.order_apk_first(by_version[ver]),
    }
  end

  local envelope = {
    provider = "sourceforge",
    request = "releases",
    owner = project,
    repo = project,
    cache_key = cache_key,
    source = source,
    revalidated = revalidated,
    candidates = #candidates > 0 and candidates or nil,
    diagnostics = diagnostics,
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

return sourceforge_releases
