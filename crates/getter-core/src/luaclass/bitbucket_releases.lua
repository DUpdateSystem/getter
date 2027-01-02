-- Bitbucket Cloud Releases/Downloads provider over generic getter.http + getter.cache.
--
-- Primary:  GET https://api.bitbucket.org/2.0/repositories/{workspace}/{repo}/downloads?pagelen=50
-- Fallback: GET https://api.bitbucket.org/2.0/repositories/{workspace}/{repo}/refs/tags?sort=-target.date&pagelen=20
--           -> zip archive at https://bitbucket.org/{workspace}/{repo}/get/{tag}.zip

local checksums = require("luaclass.checksums")
local release_assets = require("luaclass.release_assets")
local http_cache = require("luaclass.http_cache")

local bitbucket_releases = {}

local DEFAULT_API_BASE_URL = "https://api.bitbucket.org/2.0"
local DEFAULT_WEB_BASE_URL = "https://bitbucket.org"
local CACHE_VERSION = "bitbucket-releases-v1"

local function trim_trailing_slash(s)
  return (string.gsub(s, "/+$", ""))
end

local function non_empty_string(v)
  if type(v) == "string" and v ~= "" then
    return v
  end
  return nil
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

local function extract_version_from_filename(name)
  local clean = strip_archive_ext(name)
  return string.match(clean, "[vV]?(%d+%.%d+%.%d+[%-%w]*)")
    or string.match(clean, "[vV]?(%d+%.%d+)")
end

local function normalize_downloads(body)
  local decoded = getter.json.decode(body)
  if type(decoded) ~= "table" then
    error("Bitbucket downloads response must be a JSON object")
  end
  local values = type(decoded.values) == "table" and decoded.values or {}
  local items = {}
  for _, entry in ipairs(values) do
    if type(entry) == "table" and non_empty_string(entry.name) then
      local href = type(entry.links) == "table"
        and type(entry.links.self) == "table"
        and non_empty_string(entry.links.self.href)
      if href ~= nil then
        items[#items + 1] = {
          name = entry.name,
          url = href,
          created_on = entry.created_on,
          size = entry.size,
        }
      end
    end
  end
  return items
end

local function normalize_tags(body)
  local decoded = getter.json.decode(body)
  if type(decoded) ~= "table" then
    error("Bitbucket tags response must be a JSON object")
  end
  local values = type(decoded.values) == "table" and decoded.values or {}
  local tags = {}
  for _, entry in ipairs(values) do
    if type(entry) == "table" and non_empty_string(entry.name) then
      tags[#tags + 1] = {
        name = entry.name,
        message = entry.message,
      }
    end
  end
  return tags
end

function bitbucket_releases.release_candidates(spec)
  if type(spec) ~= "table" then
    error("bitbucket_releases.release_candidates expects a table")
  end

  local workspace = non_empty_string(spec.workspace) or non_empty_string(spec.owner)
  if workspace == nil then
    error("bitbucket_releases requires non-empty string field 'workspace' or 'owner'")
  end
  local repo = non_empty_string(spec.repo)
  if repo == nil then
    error("bitbucket_releases requires non-empty string field 'repo'")
  end

  local api_base_url =
    trim_trailing_slash(non_empty_string(spec.api_base_url) or DEFAULT_API_BASE_URL)
  local web_base_url =
    trim_trailing_slash(non_empty_string(spec.web_base_url) or DEFAULT_WEB_BASE_URL)
  local is_private = spec.private == true or spec.visibility == "private"
  local secret_ref = "bitbucket.token"
  local skip_mirror = has_secret(secret_ref) or is_private

  local asset_spec = type(spec.asset) == "table" and spec.asset or {}
  local asset_filter = {
    include = non_empty_string(asset_spec.include) or non_empty_string(spec.asset_include),
    exclude = non_empty_string(asset_spec.exclude) or non_empty_string(spec.asset_exclude),
    apk_only = spec.apk_only == true,
  }

  local dl_cache_key = "bitbucket:"
    .. CACHE_VERSION
    .. ":downloads:"
    .. api_base_url
    .. "/"
    .. workspace
    .. "/"
    .. repo
  local dl_url = api_base_url
    .. "/repositories/"
    .. workspace
    .. "/"
    .. repo
    .. "/downloads?pagelen=50"

  local fetched = http_cache.fetch_json({
    cache_key = dl_cache_key,
    provider = "bitbucket",
    url = dl_url,
    headers = {
      ["Accept"] = "application/json",
      ["User-Agent"] = "UpgradeAll-getter",
    },
    auth_secret = secret_ref,
    permission_id = "bitbucket",
    use_builtin_http = skip_mirror,
    check_permission = true,
    parse = normalize_downloads,
    report_error = function(http_res, err_msg, has_stale)
      if type(getter.provider) == "table" and type(getter.provider.report_error) == "function" then
        local status = type(http_res) == "table" and http_res.status or nil
        local message = status ~= nil
            and ("Bitbucket downloads request failed: http status: " .. tostring(status))
          or err_msg
        return getter.provider.report_error(
          "bitbucket",
          api_base_url,
          status,
          message,
          has_stale,
          nil
        )
      end
      return nil
    end,
  })

  local candidates = {}
  local by_version = {}
  local version_order = {}
  local downloads = type(fetched.value) == "table" and fetched.value or {}
  for _, item in ipairs(downloads) do
    if type(item) == "table" and asset_matches(item.name, asset_filter) then
      local ver = extract_version_from_filename(item.name) or "latest"
      if by_version[ver] == nil then
        by_version[ver] = {}
        version_order[#version_order + 1] = ver
      end
      by_version[ver][#by_version[ver] + 1] = {
        name = item.name,
        url = item.url,
        file_name = item.name,
        checksum_url = checksums.find_checksum_url(downloads, item.name),
      }
    end
  end
  if asset_filter.apk_only then
    for _, ver in ipairs(version_order) do
      release_assets.mark_non_apk_manual_only(by_version[ver])
    end
  end
  for _, ver in ipairs(version_order) do
    candidates[#candidates + 1] = {
      version = ver,
      source = "bitbucket",
      artifacts = release_assets.order_apk_first(by_version[ver]),
    }
  end

  local cache_key = dl_cache_key
  local source = fetched.source
  local revalidated = fetched.revalidated == true
  local diagnostics = fetched.diagnostics or {}

  -- Fallback to tags + source zip if downloads list is empty and not explicitly disabled.
  if #candidates == 0 and spec.fallback_to_tags ~= false and not asset_filter.apk_only then
    local tags_cache_key = "bitbucket:"
      .. CACHE_VERSION
      .. ":tags:"
      .. api_base_url
      .. "/"
      .. workspace
      .. "/"
      .. repo
    local tags_url = api_base_url
      .. "/repositories/"
      .. workspace
      .. "/"
      .. repo
      .. "/refs/tags?sort=-target.date&pagelen=20"
    local tags_fetched = http_cache.fetch_json({
      cache_key = tags_cache_key,
      provider = "bitbucket",
      url = tags_url,
      headers = {
        ["Accept"] = "application/json",
        ["User-Agent"] = "UpgradeAll-getter",
      },
      auth_secret = secret_ref,
      permission_id = "bitbucket",
      use_builtin_http = skip_mirror,
      check_permission = true,
      parse = normalize_tags,
    })
    cache_key = tags_cache_key
    source = tags_fetched.source
    revalidated = tags_fetched.revalidated == true
    for _, tag in ipairs(type(tags_fetched.value) == "table" and tags_fetched.value or {}) do
      if type(tag) == "table" and non_empty_string(tag.name) then
        local file_name = repo .. "-" .. tag.name .. ".zip"
        if asset_matches(file_name, asset_filter) then
          -- Annotated tag messages act as release notes and may link files.
          local artifacts = {
              {
                name = file_name,
                url = web_base_url
                  .. "/"
                  .. workspace
                  .. "/"
                  .. repo
                  .. "/get/"
                  .. tag.name
                  .. ".zip",
                file_name = file_name,
              },
          }
          release_assets.append_changelog_links(artifacts, tag.message)
          artifacts = release_assets.order_apk_first(artifacts)
          if asset_filter.apk_only then
            release_assets.mark_non_apk_manual_only(artifacts)
          end
          candidates[#candidates + 1] = {
            version = tag.name,
            changelog = tag.message,
            source = "bitbucket",
            artifacts = artifacts,
          }
        end
      end
    end
  end

  local envelope = {
    provider = "bitbucket",
    request = "releases",
    owner = workspace,
    repo = repo,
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

return bitbucket_releases
