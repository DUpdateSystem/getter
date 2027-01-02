-- Gitee Releases provider implemented in Lua over generic getter.http + getter.cache.
--
-- API: GET https://gitee.com/api/v5/repos/{owner}/{repo}/releases?per_page=20&page=1
-- Supports optional PAT (gitee.token or host-scoped gitee.host.<seg>.token) via
-- Authorization: Bearer <token>, conditional caching via luaclass.http_cache,
-- and PAT/private mirror-skip.

local checksums = require("luaclass.checksums")
local release_assets = require("luaclass.release_assets")
local http_cache = require("luaclass.http_cache")

local gitee_releases = {}

local DEFAULT_API_BASE_URL = "https://gitee.com/api/v5"
local DEFAULT_WEB_BASE_URL = "https://gitee.com"
local CACHE_VERSION = "gitee-releases-v1"

local function trim_trailing_slash(s)
  return (string.gsub(s, "/+$", ""))
end

local function non_empty_string(v)
  if type(v) == "string" and v ~= "" then
    return v
  end
  return nil
end

local function require_string(tbl, field)
  local v = tbl[field]
  if type(v) ~= "string" or v == "" then
    error("gitee_releases requires non-empty string field '" .. field .. "'")
  end
  return v
end

local function extract_host(url)
  local host = string.match(string.lower(url or ""), "^https?://([^/:?#]+)")
  return non_empty_string(host)
end

local function is_default_or_loopback_host(host)
  if not non_empty_string(host) then
    return true
  end
  return host == "gitee.com"
    or host == "localhost"
    or host == "[::1]"
    or string.match(host, "^127%.%d+%.%d+%.%d+$") ~= nil
end

local function resolve_secret_ref(api_base_url)
  local host = extract_host(api_base_url)
  if host ~= nil and not is_default_or_loopback_host(host) then
    if
      type(getter) == "table"
      and type(getter.secrets) == "table"
      and type(getter.secrets.host_ref) == "function"
    then
      local scoped = getter.secrets.host_ref("gitee", host, "token")
      if non_empty_string(scoped) then
        return scoped
      end
    end
    local seg = "h_" .. string.gsub(string.gsub(host, "%.", "__"), "[^a-z0-9_]", "_")
    return "gitee.host." .. seg .. ".token"
  end
  return "gitee.token"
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

local function file_name_from_url(url)
  local clean = string.match(url, "^([^?#]+)") or url
  return non_empty_string(string.match(clean, "/([^/]+)$")) or url
end

local function normalize_gitee_releases(body)
  local decoded = getter.json.decode(body)
  if type(decoded) ~= "table" then
    error("Gitee releases response must be a JSON array")
  end
  local releases = {}
  for _, release in ipairs(decoded) do
    if type(release) == "table" then
      local assets = {}
      if type(release.assets) == "table" then
        for _, asset in ipairs(release.assets) do
          if type(asset) == "table" and non_empty_string(asset.browser_download_url) then
            assets[#assets + 1] = {
              name = non_empty_string(asset.name) or file_name_from_url(asset.browser_download_url),
              browser_download_url = asset.browser_download_url,
            }
          end
        end
      end
      releases[#releases + 1] = {
        tag_name = release.tag_name,
        name = release.name,
        body = release.body,
        prerelease = release.prerelease == true,
        assets = assets,
      }
    end
  end
  return releases
end

function gitee_releases.release_candidates(spec)
  if type(spec) ~= "table" then
    error("gitee_releases.release_candidates expects a table")
  end

  local owner = require_string(spec, "owner")
  local repo = require_string(spec, "repo")
  local is_private = spec.private == true or spec.visibility == "private"
  local include_prereleases = spec.include_prereleases == true

  local web_base_url = DEFAULT_WEB_BASE_URL
  if non_empty_string(spec.web_base_url) then
    web_base_url = trim_trailing_slash(spec.web_base_url)
  elseif non_empty_string(spec.host) then
    local h = trim_trailing_slash(spec.host)
    web_base_url = string.match(h, "^https?://") and h or ("https://" .. h)
  end

  local api_base_url =
    trim_trailing_slash(non_empty_string(spec.api_base_url) or (web_base_url .. "/api/v5"))

  local secret_ref = resolve_secret_ref(api_base_url)
  local has_token = has_secret(secret_ref)
  local skip_mirror = has_token or is_private

  local asset_spec = type(spec.asset) == "table" and spec.asset or {}
  local asset_filter = {
    include = non_empty_string(asset_spec.include) or non_empty_string(spec.asset_include),
    exclude = non_empty_string(asset_spec.exclude) or non_empty_string(spec.asset_exclude),
    apk_only = spec.apk_only == true,
  }

  local cache_key = "gitee:"
    .. CACHE_VERSION
    .. ":releases:"
    .. api_base_url
    .. "/"
    .. owner
    .. "/"
    .. repo
  local request_url = api_base_url
    .. "/repos/"
    .. owner
    .. "/"
    .. repo
    .. "/releases?per_page=20&page=1"

  local fetched = http_cache.fetch_json({
    cache_key = cache_key,
    provider = "gitee",
    url = request_url,
    headers = {
      ["Accept"] = "application/json",
      ["User-Agent"] = "UpgradeAll-getter",
    },
    auth_secret = secret_ref,
    permission_id = "gitee",
    use_builtin_http = skip_mirror,
    check_permission = true,
    parse = normalize_gitee_releases,
    report_error = function(http_res, err_msg, has_stale)
      if type(getter.provider) == "table" and type(getter.provider.report_error) == "function" then
        local status = type(http_res) == "table" and http_res.status or nil
        local message = status ~= nil
            and ("Gitee releases request failed: http status: " .. tostring(status))
          or err_msg
        return getter.provider.report_error("gitee", api_base_url, status, message, has_stale, nil)
      end
      return nil
    end,
  })

  local candidates = {}
  local eligible_count = 0
  for _, release in ipairs(type(fetched.value) == "table" and fetched.value or {}) do
    if type(release) == "table" and (include_prereleases or not release.prerelease) then
      local version = non_empty_string(release.tag_name) or non_empty_string(release.name)
      if version ~= nil then
        eligible_count = eligible_count + 1
        local artifacts = {}
        local release_asset_list = type(release.assets) == "table" and release.assets or {}
        local checksum_entries = {}
        for _, asset in ipairs(release_asset_list) do
          if type(asset) == "table" and non_empty_string(asset.browser_download_url) then
            local name = non_empty_string(asset.name)
              or file_name_from_url(asset.browser_download_url)
            checksum_entries[#checksum_entries + 1] = {
              name = name,
              url = asset.browser_download_url,
            }
          end
        end
        for _, asset in ipairs(release_asset_list) do
          if type(asset) == "table" and non_empty_string(asset.browser_download_url) then
            local name = non_empty_string(asset.name)
              or file_name_from_url(asset.browser_download_url)
            if asset_matches(name, asset_filter) then
              artifacts[#artifacts + 1] = {
                name = name,
                url = asset.browser_download_url,
                file_name = name,
                checksum_url = checksums.find_checksum_url(checksum_entries, name),
              }
            end
          end
        end
        -- Links written in the release notes are added (deduplicated) so
        -- releases that only link downloads there stay usable.
        release_assets.append_changelog_links(artifacts, release.body)
        artifacts = release_assets.order_apk_first(artifacts)
        if asset_filter.apk_only then
          release_assets.mark_non_apk_manual_only(artifacts)
        end
        if #artifacts > 0 then
          candidates[#candidates + 1] = {
            version = version,
            changelog = release.body,
            source = "gitee",
            artifacts = artifacts,
          }
        end
      end
    end
  end

  local diagnostics = fetched.diagnostics or {}
  if #candidates == 0 and eligible_count > 0 then
    diagnostics[#diagnostics + 1] = {
      code = "provider.gitee.asset_not_found",
      message = "no Gitee release assets matched the requested filters",
      provider = "gitee",
      owner = owner,
      repo = repo,
      cache_key = cache_key,
    }
  end

  local envelope = {
    provider = "gitee",
    request = "releases",
    owner = owner,
    repo = repo,
    cache_key = cache_key,
    source = fetched.source,
    revalidated = fetched.revalidated == true,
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

return gitee_releases
