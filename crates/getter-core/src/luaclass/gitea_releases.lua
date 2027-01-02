-- Codeberg / Gitea / Forgejo Releases provider implemented in Lua over generic getter.http + getter.cache.
--
-- Features:
--   1. Supports Codeberg (https://codeberg.org default) and any self-hosted Gitea or Forgejo instance
--      via spec.host / spec.web_base_url / spec.api_base_url.
--   2. Conditional caching via luaclass.http_cache (If-None-Match / If-Modified-Since + 304 Not Modified).
--   3. Release attachments (assets[].browser_download_url + name + size) with automatic source archive
--      fallback (zipball_url / tarball_url) when a release has no binary assets.
--   4. Optional PAT authentication (codeberg.token for Codeberg, gitea.token for Gitea/Forgejo) with
--      mirror-skip policy for authenticated and private repositories.

local checksums = require("luaclass.checksums")
local release_assets = require("luaclass.release_assets")
local http_cache = require("luaclass.http_cache")

local gitea_releases = {}

local DEFAULT_CODEBERG_WEB_URL = "https://codeberg.org"
local DEFAULT_CODEBERG_API_URL = "https://codeberg.org/api/v1"
local GITEA_RELEASES_CACHE_VERSION = "gitea-releases-v1"
local DEFAULT_LIMIT = 30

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
    error("gitea_releases requires non-empty string field '" .. field .. "'")
  end
  return v
end

local function log_info(provider_id, message)
  if type(getter) == "table"
      and type(getter.log) == "table"
      and type(getter.log.info) == "function" then
    getter.log.info("getter::provider::" .. provider_id, message)
  end
end

local function has_secret(secret_ref)
  if type(getter_builtin) == "table"
      and type(getter_builtin.secrets) == "table"
      and type(getter_builtin.secrets.has) == "function" then
    return getter_builtin.secrets.has(secret_ref) == true
  end
  if type(getter) == "table"
      and type(getter.secrets) == "table"
      and type(getter.secrets.has) == "function" then
    return getter.secrets.has(secret_ref) == true
  end
  return false
end

local function rewrite_url_for_provider(url, provider_id)
  if type(getter) == "table"
      and type(getter.url) == "table"
      and type(getter.url.rewrite) == "function" then
    local rewritten = getter.url.rewrite(url, provider_id)
    if non_empty_string(rewritten) then
      return rewritten
    end
  end
  return url
end

local function normalize_host_to_web_url(host)
  local trimmed = trim_trailing_slash(host)
  if string.match(trimmed, "^https?://") then
    return trimmed
  end
  return "https://" .. trimmed
end

local function is_codeberg_url(url)
  local lower = string.lower(url or "")
  return string.match(lower, "^https?://codeberg%.org[:/]") ~= nil
      or lower == "https://codeberg.org"
      or lower == "http://codeberg.org"
end

local function is_official_or_loopback_codeberg_url(url)
  local lower = string.lower(url or "")
  if is_codeberg_url(lower)
      or string.match(lower, "^https?://localhost[:/]")
      or string.match(lower, "^https?://127%.%d+%.%d+%.%d+[:/]")
      or string.match(lower, "^https?://%[::1%][:/]") then
    return true
  end
  return false
end

local function url_encode_segment(s)
  return (string.gsub(s, "([^%w%-_%.~])", function(c)
    return string.format("%%%02X", string.byte(c))
  end))
end

local function file_name_from_url(url)
  local clean = string.match(url, "^([^?#]+)") or url
  local name = string.match(clean, "/([^/]+)$")
  if non_empty_string(name) then
    return name
  end
  return url
end

local function is_apk_filename(name)
  if type(name) ~= "string" then
    return false
  end
  return string.sub(string.lower(name), -4) == ".apk"
end

local function regex_matches(pattern, text)
  if type(getter) == "table"
      and type(getter.regex) == "table"
      and type(getter.regex.is_match) == "function" then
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
  if non_empty_string(filter.include) then
    if not regex_matches(filter.include, name) then
      return false
    end
  end
  if non_empty_string(filter.exclude) then
    if regex_matches(filter.exclude, name) then
      return false
    end
  end
  return true
end

local function build_candidates(releases, repo, options)
  local candidates = {}
  local eligible_count = 0
  if type(releases) ~= "table" then
    return candidates, eligible_count
  end

  for _, release in ipairs(releases) do
    if type(release) == "table" then
      local is_draft = release.draft == true
      local is_prerelease = release.prerelease == true
      if (not is_draft or options.include_draft)
          and (not is_prerelease or options.include_prerelease) then
        local version = non_empty_string(release.tag_name) or non_empty_string(release.name)
        if version ~= nil then
          eligible_count = eligible_count + 1
          local artifacts = {}
          local checksum_entries = {}
          if type(release.assets) == "table" then
            for _, asset in ipairs(release.assets) do
              if type(asset) == "table" then
                local raw_url = non_empty_string(asset.browser_download_url)
                if raw_url ~= nil then
                  local name = non_empty_string(asset.name) or file_name_from_url(raw_url)
                  local download_url = options.skip_asset_mirror and raw_url
                      or rewrite_url_for_provider(raw_url, options.provider_id)
                  checksum_entries[#checksum_entries + 1] = { name = name, url = download_url }
                end
              end
            end
            for _, asset in ipairs(release.assets) do
              if type(asset) == "table" and non_empty_string(asset.browser_download_url) then
                local raw_url = asset.browser_download_url
                local name = non_empty_string(asset.name) or file_name_from_url(raw_url)
                if asset_matches(name, options.asset_filter) then
                  local download_url = options.skip_asset_mirror and raw_url
                      or rewrite_url_for_provider(raw_url, options.provider_id)
                  local entry = {
                    name = name,
                    url = download_url,
                    file_name = name,
                    checksum_url = checksums.find_checksum_url(checksum_entries, name),
                  }
                  if type(asset.size) == "number" and asset.size >= 0 then
                    entry.size = asset.size
                  end
                  artifacts[#artifacts + 1] = entry
                end
              end
            end
          end

          -- Fallback to source archive (zipball_url preferred, then tarball_url) when no binary assets exist.
          if #artifacts == 0 and options.allow_source_archive_fallback then
            local fallback_url = non_empty_string(release.zipball_url)
            local fallback_ext = ".zip"
            if fallback_url == nil then
              fallback_url = non_empty_string(release.tarball_url)
              fallback_ext = ".tar.gz"
            end
            if fallback_url ~= nil then
              local safe_tag = string.gsub(version, "[^%w%.%-_]", "_")
              local fallback_name = repo .. "-" .. safe_tag .. fallback_ext
              if asset_matches(fallback_name, options.asset_filter) then
                local download_url = options.skip_asset_mirror and fallback_url
                    or rewrite_url_for_provider(fallback_url, options.provider_id)
                artifacts[#artifacts + 1] = {
                  name = fallback_name,
                  url = download_url,
                  file_name = fallback_name,
                }
              end
            end
          end

          -- Links written in the release notes are added (deduplicated) so
          -- releases that only link downloads there stay usable.
          release_assets.append_changelog_links(artifacts, release.body)
          artifacts = release_assets.order_apk_first(artifacts)
          if options.asset_filter.apk_only then
            release_assets.mark_non_apk_manual_only(artifacts)
          end
          if #artifacts > 0 then
            candidates[#candidates + 1] = {
              version = version,
              changelog = release.body,
              source = options.provider_id,
              artifacts = artifacts,
            }
          end
        end
      end
    end
  end

  return candidates, eligible_count
end

local function normalize_gitea_releases(body)
  local decoded = getter.json.decode(body)
  if type(decoded) ~= "table" then
    error("Gitea/Forgejo releases response must be a JSON array")
  end
  local releases = {}
  for _, release in ipairs(decoded) do
    if type(release) == "table" then
      local assets = {}
      if type(release.assets) == "table" then
        for _, asset in ipairs(release.assets) do
          if type(asset) == "table" then
            assets[#assets + 1] = {
              name = asset.name,
              browser_download_url = asset.browser_download_url,
              size = asset.size,
            }
          end
        end
      end
      releases[#releases + 1] = {
        name = release.name,
        tag_name = release.tag_name,
        body = release.body,
        draft = release.draft == true,
        prerelease = release.prerelease == true,
        zipball_url = release.zipball_url,
        tarball_url = release.tarball_url,
        assets = assets,
      }
    end
  end
  return releases
end

function gitea_releases.release_candidates(spec)
  if type(spec) ~= "table" then
    error("gitea_releases.release_candidates expects a table")
  end

  local owner = require_string(spec, "owner")
  local repo = require_string(spec, "repo")
  local is_private = spec.private == true or spec.visibility == "private"

  local explicit_host = non_empty_string(spec.host)
  local explicit_web = non_empty_string(spec.web_base_url)
  local explicit_api = non_empty_string(spec.api_base_url)

  local web_base_url
  local api_base_url
  if explicit_web ~= nil then
    web_base_url = trim_trailing_slash(explicit_web)
  elseif explicit_host ~= nil then
    web_base_url = normalize_host_to_web_url(explicit_host)
  elseif explicit_api ~= nil then
    web_base_url = string.match(trim_trailing_slash(explicit_api), "^(.*)/api/v1$")
        or trim_trailing_slash(explicit_api)
  else
    web_base_url = DEFAULT_CODEBERG_WEB_URL
  end

  if explicit_api ~= nil then
    api_base_url = trim_trailing_slash(explicit_api)
  else
    api_base_url = web_base_url .. "/api/v1"
  end

  local raw_provider = non_empty_string(spec.provider)
  local provider_id
  if raw_provider == "codeberg" then
    provider_id = "codeberg"
  elseif raw_provider == "gitea" or raw_provider == "forgejo" then
    provider_id = "gitea"
  elseif is_codeberg_url(web_base_url) or is_codeberg_url(api_base_url) then
    provider_id = "codeberg"
  else
    provider_id = "gitea"
  end

  local auth_secret = provider_id == "codeberg" and "codeberg.token" or "gitea.token"
  local has_token = has_secret(auth_secret)
  local skip_api_mirror = has_token or is_private

  local self_hosted = explicit_host ~= nil or explicit_web ~= nil or explicit_api ~= nil
  if skip_api_mirror then
    if provider_id == "codeberg" and not self_hosted and not is_official_or_loopback_codeberg_url(api_base_url) then
      api_base_url = DEFAULT_CODEBERG_API_URL
    end
    local reason = is_private and "private repository" or (auth_secret .. " configured")
    log_info(provider_id, "skipping mirror/URL rewrite for API request " .. owner .. "/" .. repo .. " (" .. reason .. ")")
  end

  local limit = DEFAULT_LIMIT
  if type(spec.limit) == "number" and spec.limit >= 1 and spec.limit <= 100 then
    limit = math.floor(spec.limit)
  end

  local asset_spec = type(spec.asset) == "table" and spec.asset or {}
  local asset_filter = {
    include = non_empty_string(asset_spec.include),
    exclude = non_empty_string(asset_spec.exclude),
    apk_only = spec.apk_only == true,
  }

  local cache_key = provider_id
      .. ":"
      .. GITEA_RELEASES_CACHE_VERSION
      .. ":releases:"
      .. api_base_url
      .. "/"
      .. owner
      .. "/"
      .. repo
  local raw_api_url = api_base_url
      .. "/repos/"
      .. url_encode_segment(owner)
      .. "/"
      .. url_encode_segment(repo)
      .. "/releases?limit="
      .. tostring(limit)
  local request_url = skip_api_mirror and raw_api_url or rewrite_url_for_provider(raw_api_url, provider_id)

  local fetched = http_cache.fetch_json({
    cache_key = cache_key,
    provider = provider_id,
    url = request_url,
    headers = {
      ["Accept"] = "application/json",
      ["User-Agent"] = "UpgradeAll-getter",
    },
    auth_secret = auth_secret,
    permission_id = provider_id,
    use_builtin_http = skip_api_mirror,
    check_permission = true,
    parse = normalize_gitea_releases,
    report_error = function(http_res, err_msg, has_stale)
      if type(getter.provider) == "table" and type(getter.provider.report_error) == "function" then
        local status = type(http_res) == "table" and http_res.status or nil
        local message = err_msg
        if status ~= nil then
          message = provider_id .. " releases request failed: http status: " .. tostring(status)
        end
        return getter.provider.report_error(provider_id, api_base_url, status, message, has_stale, nil)
      end
      return nil
    end,
  })

  if is_private then
    log_info(provider_id, "skipping mirror/URL rewrite for private asset downloads " .. owner .. "/" .. repo)
  end

  local candidates, eligible_count = build_candidates(fetched.value, repo, {
    provider_id = provider_id,
    asset_filter = asset_filter,
    include_draft = spec.include_draft == true,
    include_prerelease = spec.include_prerelease == true,
    allow_source_archive_fallback = spec.allow_source_archive_fallback ~= false,
    skip_asset_mirror = is_private,
  })

  if is_private
      and type(getter_builtin) == "table"
      and type(getter_builtin.url) == "table"
      and type(getter_builtin.url.require_direct_download) == "function" then
    for _, candidate in ipairs(candidates) do
      for _, artifact in ipairs(candidate.artifacts) do
        getter_builtin.url.require_direct_download(artifact.url)
      end
    end
  end

  local diagnostics = fetched.diagnostics or {}
  if #candidates == 0 and eligible_count > 0 then
    local msg
    if asset_filter.apk_only then
      msg = "no installable Android APK assets matched the requested " .. provider_id .. " release filters"
    else
      msg = "no " .. provider_id .. " release assets matched the requested filters"
    end
    diagnostics[#diagnostics + 1] = {
      code = "provider." .. provider_id .. ".asset_not_found",
      message = msg,
      provider = provider_id,
      owner = owner,
      repo = repo,
      cache_key = cache_key,
    }
  end

  local envelope = {
    provider = provider_id,
    request = "releases",
    owner = owner,
    repo = repo,
    cache_key = cache_key,
    source = fetched.source,
    revalidated = fetched.revalidated == true,
    candidates = #candidates > 0 and candidates or nil,
    diagnostics = diagnostics,
  }

  if type(getter) == "table"
      and type(getter.provider) == "table"
      and type(getter.provider.record_call) == "function" then
    getter.provider.record_call(envelope)
  end

  return envelope
end

function gitea_releases.package(spec)
  if type(spec) ~= "table" then
    error("gitea_releases.package expects a table")
  end
  local result = gitea_releases.release_candidates(spec)
  local candidates = result.candidates or {}
  if spec.install ~= nil then
    for _, candidate in ipairs(candidates) do
      candidate.install = spec.install
    end
  end
  local package = {
    name = spec.name or spec.repo,
    source_priority = { result.provider },
    updates = candidates,
  }
  if spec.android_package ~= nil then
    package.installed = {
      { kind = "android_package", package_name = require_string(spec, "android_package") },
    }
  end
  return package_version(package)
end

return gitea_releases
