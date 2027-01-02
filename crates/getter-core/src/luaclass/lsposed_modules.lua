-- LSPosed module repository (modules.json) source implemented in Lua.
--
-- Fetches, caches, parses, and selects APK update candidates from the LSPosed
-- catalog (https://modules.lsposed.org/modules.json), with automatic fallback
-- to the official public mirror (https://backup.modules.lsposed.org/modules.json)
-- when the canonical catalog fails and the backup mirror host is granted.

local lsposed = {}

local PROVIDER_ID = "lsposed"
local CACHE_VERSION = "modules-v2"
local USER_AGENT = "UpgradeAll-getter"
local APK_CONTENT_TYPE = "application/vnd.android.package-archive"
local OFFICIAL_ENDPOINT_ID = "official"
local BACKUP_ENDPOINT_ID = "backup"
local CUSTOM_ENDPOINT_ID = "custom"
local OFFICIAL_URL = "https://modules.lsposed.org/modules.json"
local BACKUP_URL = "https://backup.modules.lsposed.org/modules.json"
local MIRROR_FALLBACK_CODE = "provider.lsposed.mirror_fallback"
local PACKAGE_NOT_FOUND_CODE = "provider.lsposed.package_not_found"

local function trim(s)
  if type(s) ~= "string" then
    return nil
  end
  local trimmed = s:match("^%s*(.-)%s*$")
  if trimmed == "" then
    return nil
  end
  return trimmed
end

local function ends_with_apk_ci(s)
  if type(s) ~= "string" then
    return false
  end
  return string.lower(s):sub(-4) == ".apk"
end

local function url_path_before_query(url)
  local q = url:find("[?#]")
  if q then
    return url:sub(1, q - 1)
  end
  return url
end

local function is_json_array(tbl)
  if type(tbl) ~= "table" then
    return false
  end
  local count = 0
  local max_idx = 0
  for k, _ in pairs(tbl) do
    if type(k) ~= "number" or k < 1 or math.floor(k) ~= k then
      return false
    end
    count = count + 1
    if k > max_idx then
      max_idx = k
    end
  end
  return max_idx == count
end

function lsposed.resolve_endpoint(endpoint_id, modules_url)
  local url = trim(modules_url)
  local eid = trim(endpoint_id)
  if url ~= nil then
    if url:sub(1, 8) ~= "https://" and url:sub(1, 7) ~= "http://" then
      error("LSPosed modules_url '" .. url .. "' must be an http(s) URL")
    end
    local builtin = nil
    if url == OFFICIAL_URL then
      builtin = { endpoint_id = OFFICIAL_ENDPOINT_ID, modules_url = OFFICIAL_URL }
    elseif url == BACKUP_URL then
      builtin = { endpoint_id = BACKUP_ENDPOINT_ID, modules_url = BACKUP_URL }
    end
    if eid ~= nil then
      local expected = builtin and builtin.endpoint_id or CUSTOM_ENDPOINT_ID
      if eid ~= expected then
        error("LSPosed endpoint_id '" .. eid .. "' does not match modules_url '" .. url .. "'")
      end
    end
    if builtin then
      return builtin
    end
    return { endpoint_id = CUSTOM_ENDPOINT_ID, modules_url = url }
  end
  if eid == nil or eid == OFFICIAL_ENDPOINT_ID then
    return { endpoint_id = OFFICIAL_ENDPOINT_ID, modules_url = OFFICIAL_URL }
  elseif eid == BACKUP_ENDPOINT_ID then
    return { endpoint_id = BACKUP_ENDPOINT_ID, modules_url = BACKUP_URL }
  else
    error("LSPosed endpoint_id '" .. eid .. "' is not installed")
  end
end

function lsposed.parse_modules_json(raw)
  if type(raw) ~= "string" then
    error("failed to parse LSPosed modules JSON: expected string")
  end
  local ok, decoded = pcall(getter.json.decode, raw)
  if not ok then
    error("failed to parse LSPosed modules JSON: " .. tostring(decoded))
  end
  if raw:match("^%s*%[") == nil or not is_json_array(decoded) then
    error("LSPosed modules JSON must be an array of modules")
  end
  return decoded
end

function lsposed.find_module(modules, package_name)
  if type(modules) ~= "table" then
    return nil
  end
  for i = 1, #modules do
    local mod = modules[i]
    if type(mod) == "table" and mod.name == package_name and mod.hide ~= true then
      return mod
    end
  end
  return nil
end

local function apk_artifact(asset)
  if type(asset) ~= "table" then
    return nil
  end
  local url = trim(asset.downloadUrl)
  if url == nil then
    return nil
  end
  local name = trim(asset.name)
  local content_type_raw = type(asset.contentType) == "string" and asset.contentType or nil
  local content_type_trimmed = trim(content_type_raw)
  local is_apk = (name ~= nil and ends_with_apk_ci(name))
    or (content_type_trimmed ~= nil and string.lower(content_type_trimmed) == APK_CONTENT_TYPE)
    or ends_with_apk_ci(url_path_before_query(url))
  if not is_apk then
    return nil
  end
  local final_name = name or "module.apk"
  local artifact = {
    name = final_name,
    url = url,
    content_type = content_type_raw or APK_CONTENT_TYPE,
    file_name = final_name,
    manual_only = false,
  }
  if type(asset.size) == "number" and asset.size >= 0 and math.floor(asset.size) == asset.size then
    artifact.size = asset.size
  end
  return artifact
end

local function build_candidate(release, is_beta)
  if type(release) ~= "table" then
    return nil, nil
  end
  local version = nil
  if type(release.name) == "string" and trim(release.name) ~= nil then
    version = release.name
  elseif type(release.tagName) == "string" and trim(release.tagName) ~= nil then
    version = release.tagName
  end
  if version == nil then
    return nil, nil
  end
  local assets = type(release.releaseAssets) == "table" and release.releaseAssets or {}
  local artifacts = {}
  for i = 1, #assets do
    local art = apk_artifact(assets[i])
    if art ~= nil then
      artifacts[#artifacts + 1] = art
    end
  end
  if #artifacts == 0 then
    return nil, nil
  end
  local prerelease = is_beta or (release.isPrerelease == true)
  local candidate = {
    version = version,
    source = PROVIDER_ID,
    artifacts = artifacts,
  }
  if type(release.descriptionHTML) == "string" then
    candidate.changelog = release.descriptionHTML
  end
  if prerelease then
    candidate.channel = "prerelease"
  end
  local published_at = type(release.publishedAt) == "string" and release.publishedAt or ""
  return candidate, published_at
end

function lsposed.build_candidates(mod, opts)
  if type(mod) ~= "table" or mod.hide == true then
    return {}
  end
  local include_prereleases = type(opts) == "table" and opts.include_prereleases == true
  local combined = {}
  if type(mod.releases) == "table" then
    for i = 1, #mod.releases do
      combined[#combined + 1] = { release = mod.releases[i], beta = false }
    end
  end
  if include_prereleases and type(mod.betaReleases) == "table" then
    for i = 1, #mod.betaReleases do
      combined[#combined + 1] = { release = mod.betaReleases[i], beta = true }
    end
  end
  local entries = {}
  for i = 1, #combined do
    local item = combined[i]
    local rel = item.release
    local is_draft = type(rel) == "table" and rel.isDraft == true
    local is_pre = type(rel) == "table" and (rel.isPrerelease == true or item.beta)
    if not is_draft and (include_prereleases or not is_pre) then
      local cand, pub = build_candidate(rel, item.beta)
      if cand ~= nil then
        entries[#entries + 1] = { candidate = cand, published_at = pub, order = #entries + 1 }
      end
    end
  end
  table.sort(entries, function(a, b)
    if a.published_at ~= b.published_at then
      return a.published_at > b.published_at
    end
    return a.order < b.order
  end)
  local out = {}
  for i = 1, #entries do
    out[i] = entries[i].candidate
  end
  return out
end

local function fetch_url(url)
  local ok, resp_or_err = pcall(getter.http.get, {
    url = url,
    headers = {
      ["User-Agent"] = USER_AGENT,
      ["Accept"] = "application/json",
    },
    permission_id = PROVIDER_ID,
  })
  if not ok then
    return nil, tostring(resp_or_err)
  end
  if not resp_or_err.ok then
    return nil, "LSPosed modules request to " .. url .. " failed: http status: " .. tostring(resp_or_err.status)
  end
  return resp_or_err.body, nil
end

function lsposed.update_candidates(spec)
  local ctx = "LSPosed provider host"
  if type(spec) ~= "table" then
    error(ctx .. " expects a table")
  end
  local raw_pkg = spec.package_name
  if raw_pkg == nil then
    error(ctx .. " missing package_name")
  end
  if type(raw_pkg) ~= "string" then
    error(ctx .. " package_name must be a string, got " .. type(raw_pkg))
  end
  local package_name = trim(raw_pkg)
  if package_name == nil then
    error(ctx .. " missing package_name")
  end

  local endpoint_id = nil
  if spec.endpoint_id ~= nil then
    if type(spec.endpoint_id) ~= "string" then
      error(ctx .. " endpoint_id must be a string, got " .. type(spec.endpoint_id))
    end
    endpoint_id = trim(spec.endpoint_id)
  end

  local modules_url = nil
  if spec.modules_url ~= nil then
    if type(spec.modules_url) ~= "string" then
      error(ctx .. " modules_url must be a string, got " .. type(spec.modules_url))
    end
    modules_url = trim(spec.modules_url)
  end

  local include_prereleases = false
  if spec.include_prereleases ~= nil then
    if type(spec.include_prereleases) ~= "boolean" then
      error(ctx .. " include_prereleases must be a boolean")
    end
    include_prereleases = spec.include_prereleases
  end

  local ok_ep, ep_or_err = pcall(lsposed.resolve_endpoint, endpoint_id, modules_url)
  if not ok_ep then
    error(ctx .. " " .. tostring(ep_or_err))
  end
  local endpoint = ep_or_err

  -- Enforce permission upfront (matches prior Rust host behavior even on cache hit).
  getter.http.check_permission({
    url = endpoint.modules_url,
    permission_id = PROVIDER_ID,
  })

  local cache_key = PROVIDER_ID .. ":" .. CACHE_VERSION .. ":" .. endpoint.modules_url
  local mode = getter.cache.mode()
  local cached = getter.cache.get(cache_key)
  local modules = nil
  local served_url = nil
  local source = nil
  local diagnostics = {}

  if mode ~= "force_refresh" and cached ~= nil then
    modules = cached.value
    if type(cached.freshness) == "table" and type(cached.freshness.served_url) == "string" then
      served_url = cached.freshness.served_url
    end
    source = "cache"
  elseif mode == "cache_only" then
    error("provider cache-only miss for '" .. cache_key .. "' (" .. PROVIDER_ID .. ")")
  else
    local body, err_primary = fetch_url(endpoint.modules_url)
    local actual_url = endpoint.modules_url
    if body == nil and endpoint.endpoint_id == OFFICIAL_ENDPOINT_ID then
      local backup_allowed = pcall(getter.http.check_permission, {
        url = BACKUP_URL,
        permission_id = PROVIDER_ID,
      })
      if backup_allowed then
        local backup_body, err_backup = fetch_url(BACKUP_URL)
        if backup_body ~= nil then
          body = backup_body
          actual_url = BACKUP_URL
        else
          err_primary = tostring(err_primary) .. "; backup mirror failed: " .. tostring(err_backup)
        end
      end
    end

    if body ~= nil then
      local ok_parse, parsed = pcall(lsposed.parse_modules_json, body)
      if ok_parse then
        modules = parsed
        served_url = actual_url
        source = "refreshed"
        getter.cache.put({
          key = cache_key,
          provider = PROVIDER_ID,
          value = modules,
          freshness = { served_url = served_url },
          raw_body = body,
        })
      else
        err_primary = tostring(parsed)
      end
    end

    if modules == nil then
      if cached ~= nil then
        modules = cached.value
        if type(cached.freshness) == "table" and type(cached.freshness.served_url) == "string" then
          served_url = cached.freshness.served_url
        end
        source = "stale"
        diagnostics[#diagnostics + 1] = {
          code = "cache.refresh_failed",
          message = tostring(err_primary),
          cache_key = cache_key,
          provider = PROVIDER_ID,
          stale_fetched_at_unix = cached.fetched_at_unix,
        }
        diagnostics[#diagnostics + 1] = {
          code = "used_stale_cache",
          message = "using cached " .. PROVIDER_ID .. " response after refresh failed",
          cache_key = cache_key,
          provider = PROVIDER_ID,
          stale_fetched_at_unix = cached.fetched_at_unix,
        }
      else
        error("provider refresh failed: " .. tostring(err_primary))
      end
    end
  end

  if served_url ~= nil and served_url ~= endpoint.modules_url then
    diagnostics[#diagnostics + 1] = {
      code = MIRROR_FALLBACK_CODE,
      message = "LSPosed catalog " .. endpoint.modules_url .. " was unavailable; served from mirror " .. served_url,
      provider = PROVIDER_ID,
      served_url = served_url,
      cache_key = cache_key,
    }
  end

  local mod = lsposed.find_module(modules, package_name)
  local candidates = mod ~= nil and lsposed.build_candidates(mod, {
    include_prereleases = include_prereleases,
  }) or {}

  if mod == nil then
    diagnostics[#diagnostics + 1] = {
      code = PACKAGE_NOT_FOUND_CODE,
      message = "LSPosed repository has no listed module '" .. package_name .. "'",
      provider = PROVIDER_ID,
      package_name = package_name,
      cache_key = cache_key,
    }
  end

  local envelope = {
    provider = PROVIDER_ID,
    request = "modules",
    endpoint_id = endpoint.endpoint_id,
    endpoint_url = endpoint.modules_url,
    served_url = served_url,
    package_name = package_name,
    available = mod ~= nil,
    cache_key = cache_key,
    source = source,
    diagnostics = diagnostics,
  }
  if #candidates > 0 then
    envelope.candidates = candidates
  end
  return envelope
end

return lsposed
