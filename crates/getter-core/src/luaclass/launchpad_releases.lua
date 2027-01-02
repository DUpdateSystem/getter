-- Launchpad Releases provider over generic getter.http + getter.cache.
--
-- API: GET https://api.launchpad.net/1.0/{project}/releases
--      -> for each recent release, GET entry.files_collection_link

local checksums = require("luaclass.checksums")
local release_assets = require("luaclass.release_assets")
local http_cache = require("luaclass.http_cache")

local launchpad_releases = {}

local DEFAULT_API_BASE_URL = "https://api.launchpad.net/1.0"
local CACHE_VERSION = "launchpad-releases-v1"
local DEFAULT_MAX_RELEASES = 5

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

local function file_name_from_url(url)
  local clean = string.match(url or "", "^([^?#]+)") or (url or "")
  return non_empty_string(string.match(clean, "/([^/]+)$")) or clean
end

local function normalize_releases(body)
  local decoded = getter.json.decode(body)
  if type(decoded) ~= "table" then
    error("Launchpad releases response must be a JSON object")
  end
  local entries = type(decoded.entries) == "table" and decoded.entries or {}
  local releases = {}
  for _, entry in ipairs(entries) do
    if type(entry) == "table" and non_empty_string(entry.version) then
      releases[#releases + 1] = {
        version = entry.version,
        release_notes = entry.release_notes or entry.changelog,
        date_released = entry.date_released or "",
        files_collection_link = entry.files_collection_link,
      }
    end
  end
  table.sort(releases, function(a, b)
    if a.date_released ~= b.date_released then
      return a.date_released > b.date_released
    end
    return a.version > b.version
  end)
  return releases
end

local function normalize_files(body)
  local decoded = getter.json.decode(body)
  if type(decoded) ~= "table" then
    error("Launchpad release files response must be a JSON object")
  end
  local entries = type(decoded.entries) == "table" and decoded.entries or {}
  local files = {}
  for _, entry in ipairs(entries) do
    if type(entry) == "table" then
      local url = non_empty_string(entry.file_link) or non_empty_string(entry.self_link)
      if url ~= nil then
        local name = file_name_from_url(url)
        files[#files + 1] = {
          name = name,
          url = url,
          description = entry.description,
        }
      end
    end
  end
  return files
end

function launchpad_releases.release_candidates(spec)
  if type(spec) ~= "table" then
    error("launchpad_releases.release_candidates expects a table")
  end
  local project = non_empty_string(spec.project) or non_empty_string(spec.repo)
  if project == nil then
    error("launchpad_releases requires non-empty string field 'project'")
  end

  local api_base_url =
    trim_trailing_slash(non_empty_string(spec.api_base_url) or DEFAULT_API_BASE_URL)
  local max_releases = type(spec.max_releases) == "number"
      and spec.max_releases > 0
      and math.floor(spec.max_releases)
    or DEFAULT_MAX_RELEASES

  local asset_spec = type(spec.asset) == "table" and spec.asset or {}
  local asset_filter = {
    include = non_empty_string(asset_spec.include) or non_empty_string(spec.asset_include),
    exclude = non_empty_string(asset_spec.exclude) or non_empty_string(spec.asset_exclude),
    apk_only = spec.apk_only == true,
  }

  local releases_url = api_base_url .. "/" .. project .. "/releases"
  local cache_key = "launchpad:" .. CACHE_VERSION .. ":releases:" .. releases_url
  local fetched = http_cache.fetch_json({
    cache_key = cache_key,
    provider = "launchpad",
    url = releases_url,
    headers = {
      ["Accept"] = "application/json",
      ["User-Agent"] = "UpgradeAll-getter",
    },
    permission_id = "launchpad",
    check_permission = true,
    parse = normalize_releases,
  })

  local releases = type(fetched.value) == "table" and fetched.value or {}
  local candidates = {}
  local count = math.min(#releases, max_releases)
  for i = 1, count do
    local rel = releases[i]
    if type(rel) == "table" and non_empty_string(rel.files_collection_link) then
      local files_key = "launchpad:" .. CACHE_VERSION .. ":files:" .. rel.files_collection_link
      local ok_files, files_fetched = pcall(http_cache.fetch_json, {
        cache_key = files_key,
        provider = "launchpad",
        url = rel.files_collection_link,
        headers = {
          ["Accept"] = "application/json",
          ["User-Agent"] = "UpgradeAll-getter",
        },
        permission_id = "launchpad",
        check_permission = true,
        parse = normalize_files,
      })
      if ok_files and type(files_fetched) == "table" and type(files_fetched.value) == "table" then
        local artifacts = {}
        for _, f in ipairs(files_fetched.value) do
          if type(f) == "table" and asset_matches(f.name, asset_filter) then
            artifacts[#artifacts + 1] = {
              name = f.name,
              url = f.url,
              file_name = f.name,
              checksum_url = checksums.find_checksum_url(files_fetched.value, f.name),
            }
          end
        end
        -- Links written in the release notes are added (deduplicated) so
        -- releases that only link downloads there stay usable.
        release_assets.append_changelog_links(artifacts, rel.release_notes)
        artifacts = release_assets.order_apk_first(artifacts)
        if asset_filter.apk_only then
          release_assets.mark_non_apk_manual_only(artifacts)
        end
        if #artifacts > 0 then
          candidates[#candidates + 1] = {
            version = rel.version,
            changelog = rel.release_notes,
            source = "launchpad",
            artifacts = artifacts,
          }
        end
      end
    end
  end

  local envelope = {
    provider = "launchpad",
    request = "releases",
    owner = project,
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

return launchpad_releases
