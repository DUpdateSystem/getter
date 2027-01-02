-- Google Play Android APK provider policy.
--
-- The Rust host provides only the platform bridge transport primitive
-- (`getter_builtin.provider.google_play.fetch_release`). Version selection,
-- file filtering/deduplication, artifact kind ordering (base -> split -> obb -> patch),
-- content-type and filename defaults, SHA-256 normalization, status-to-diagnostic
-- mapping, and update candidate assembly live here in Lua.

local google_play_android = {}

local PROVIDER_ID = "google_play"
local DEFAULT_ENDPOINT_ID = "google_play"
local APK_CONTENT_TYPE = "application/vnd.android.package-archive"
local OBB_CONTENT_TYPE = "application/octet-stream"

local DIAG_BRIDGE_UNAVAILABLE = "provider.google_play.bridge_unavailable"
local DIAG_BRIDGE_FAILED = "provider.google_play.bridge_failed"
local DIAG_PACKAGE_NOT_FOUND = "provider.google_play.package_not_found"
local DIAG_REQUIRES_ACCOUNT = "provider.google_play.requires_account"
local DIAG_RATE_LIMITED = "provider.google_play.rate_limited"
local DIAG_NO_FILES = "provider.google_play.no_files"

local KIND_ORDER = {
  base = 0,
  split = 1,
  obb = 2,
  patch = 3,
}

local function trim(s)
  return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

local function require_string(tbl, field)
  local value = tbl[field]
  if type(value) ~= "string" or value == "" then
    error("google_play_android.package requires string field '" .. field .. "'")
  end
  return value
end

local function optional_string(tbl, field)
  local value = tbl[field]
  if value == nil then
    return nil
  end
  if type(value) ~= "string" then
    error("google_play_android.package field '" .. field .. "' must be a string")
  end
  if value == "" then
    return nil
  end
  return value
end

local function safe_filename_segment(value)
  return (string.gsub(value, "[^A-Za-z0-9%.%_%-]", "_"))
end

local function strip_known_suffix(stem)
  for _, suffix in ipairs({ ".apk", ".obb", ".patch" }) do
    if #stem >= #suffix and string.sub(stem, -#suffix) == suffix then
      return string.sub(stem, 1, #stem - #suffix)
    end
  end
  return stem
end

local function default_file_name(package_name, name, kind)
  local extension = "apk"
  if kind == "obb" then
    extension = "obb"
  elseif kind == "patch" then
    extension = "patch"
  end
  local safe_pkg = safe_filename_segment(package_name)
  if kind == "base" then
    return safe_pkg .. "." .. extension
  end
  local stem = strip_known_suffix(safe_filename_segment(name))
  return safe_pkg .. "-" .. stem .. "." .. extension
end

local function content_type_for_kind(kind)
  if kind == "obb" or kind == "patch" then
    return OBB_CONTENT_TYPE
  end
  return APK_CONTENT_TYPE
end

local function normalize_sha256(raw)
  if type(raw) ~= "string" then
    return nil
  end
  local s = trim(raw)
  if #s == 64 and string.match(s, "^[0-9A-Fa-f]+$") ~= nil then
    return string.lower(s)
  end
  return nil
end

local function resolve_fetch_release()
  if
    type(getter_builtin) == "table"
    and type(getter_builtin.provider) == "table"
    and type(getter_builtin.provider.google_play) == "table"
    and type(getter_builtin.provider.google_play.fetch_release) == "function"
  then
    return getter_builtin.provider.google_play.fetch_release
  end
  if
    type(getter) == "table"
    and type(getter.provider) == "table"
    and type(getter.provider.google_play) == "table"
    and type(getter.provider.google_play.fetch_release) == "function"
  then
    return getter.provider.google_play.fetch_release
  end
  error(
    "luaclass.google_play_android_apk requires operation-installed getter.provider.google_play.fetch_release"
  )
end

local function resolve_update_candidates()
  if
    type(getter) == "table"
    and type(getter.provider) == "table"
    and type(getter.provider.google_play) == "table"
    and type(getter.provider.google_play.update_candidates) == "function"
  then
    return getter.provider.google_play.update_candidates
  end
  return google_play_android.update_candidates
end

-- Pure Lua policy: maps a raw Google Play bridge response to update candidates.
function google_play_android.candidates_from_response(package_name, response)
  if type(response) ~= "table" then
    return {}
  end
  local status = response.status or "ok"
  if status ~= "ok" then
    return {}
  end

  local version = nil
  if type(response.version_name) == "string" then
    local trimmed = trim(response.version_name)
    if trimmed ~= "" then
      version = trimmed
    end
  end
  if version == nil and response.version_code ~= nil then
    version = tostring(response.version_code)
  end
  if version == nil then
    return {}
  end

  local indexed_files = {}
  for idx, file in ipairs(response.files or {}) do
    if type(file) == "table" and type(file.name) == "string" and type(file.url) == "string" then
      local name = trim(file.name)
      local url = trim(file.url)
      if name ~= "" and url ~= "" then
        local kind = type(file.kind) == "string" and file.kind or "base"
        indexed_files[#indexed_files + 1] = {
          idx = idx,
          order = KIND_ORDER[kind] or 0,
          kind = kind,
          name = name,
          url = url,
          file_name = file.file_name,
          size = file.size,
          sha256 = file.sha256,
        }
      end
    end
  end

  -- Stable sort by artifact kind order (base -> split -> obb -> patch).
  table.sort(indexed_files, function(a, b)
    if a.order ~= b.order then
      return a.order < b.order
    end
    return a.idx < b.idx
  end)

  local seen = {}
  local artifacts = {}
  for _, file in ipairs(indexed_files) do
    if not seen[file.name] then
      seen[file.name] = true
      local fname = nil
      if type(file.file_name) == "string" then
        local t = trim(file.file_name)
        if t ~= "" then
          fname = t
        end
      end
      if fname == nil then
        fname = default_file_name(package_name, file.name, file.kind)
      end
      artifacts[#artifacts + 1] = {
        name = file.name,
        url = file.url,
        content_type = content_type_for_kind(file.kind),
        file_name = fname,
        sha256 = normalize_sha256(file.sha256),
        size = file.size,
        manual_only = false,
      }
    end
  end

  if #artifacts == 0 then
    return {}
  end

  return {
    {
      version = version,
      version_code = response.version_code,
      changelog = response.changelog,
      source = PROVIDER_ID,
      artifacts = artifacts,
    },
  }
end

-- Pure Lua policy: diagnostic for a non-ok bridge status or ok status without files.
function google_play_android.status_diagnostic(package_name, response, candidate_count)
  local status = (type(response) == "table" and response.status) or "ok"
  if status == "ok" and candidate_count > 0 then
    return nil
  end
  local code, default_message
  if status == "ok" then
    code = DIAG_NO_FILES
    default_message = "Google Play returned no downloadable version for '" .. package_name .. "'"
  elseif status == "not_found" then
    code = DIAG_PACKAGE_NOT_FOUND
    default_message = "Google Play has no app for package '" .. package_name .. "'"
  elseif status == "requires_account" then
    code = DIAG_REQUIRES_ACCOUNT
    default_message = "Google Play requires an account session for '" .. package_name .. "'"
  elseif status == "rate_limited" then
    code = DIAG_RATE_LIMITED
    default_message = "Google Play rate-limited the request for '" .. package_name .. "'"
  else
    code = DIAG_BRIDGE_FAILED
    default_message = "Google Play is unavailable for '" .. package_name .. "'"
  end
  local msg = (
    type(response) == "table"
    and type(response.message) == "string"
    and response.message
  ) or default_message
  return {
    code = code,
    message = msg,
    provider = PROVIDER_ID,
    package_name = package_name,
  }
end

function google_play_android.update_candidates(spec)
  if type(spec) ~= "table" then
    error("Google Play provider host expects a table")
  end
  local fetched = resolve_fetch_release()(spec)
  local package_name = fetched.package_name
  local endpoint_id = fetched.endpoint_id or DEFAULT_ENDPOINT_ID
  local envelope = {
    provider = PROVIDER_ID,
    request = "details",
    endpoint_id = endpoint_id,
    package_name = package_name,
    available = false,
    source = fetched.source or "host_bridge",
    diagnostics = {},
  }

  if fetched.available_bridge == false then
    envelope.diagnostics = {
      {
        code = DIAG_BRIDGE_UNAVAILABLE,
        message = "Google Play host bridge is unavailable; cannot look up '" .. package_name .. "'",
        provider = PROVIDER_ID,
        package_name = package_name,
      },
    }
    return envelope
  end

  if type(fetched.error) == "string" and fetched.error ~= "" then
    envelope.diagnostics = {
      {
        code = DIAG_BRIDGE_FAILED,
        message = "Google Play host bridge failed: " .. fetched.error,
        provider = PROVIDER_ID,
        package_name = package_name,
      },
    }
    return envelope
  end

  local response = fetched.response or {}
  local candidates = google_play_android.candidates_from_response(package_name, response)
  local diag = google_play_android.status_diagnostic(package_name, response, #candidates)
  if diag ~= nil then
    envelope.diagnostics = { diag }
  end
  envelope.available = #candidates > 0
  if type(response.title) == "string" then
    envelope.title = response.title
  end
  if #candidates > 0 then
    envelope.candidates = candidates
  end
  return envelope
end

function google_play_android.package(spec)
  if type(spec) ~= "table" then
    error("google_play_android.package expects a table")
  end
  local package_name = require_string(spec, "package_name")
  local host_spec = {
    package_name = package_name,
    endpoint_id = optional_string(spec, "endpoint_id"),
    locale = optional_string(spec, "locale"),
    device_profile = optional_string(spec, "device_profile"),
  }
  local result = resolve_update_candidates()(host_spec)
  if spec.install ~= nil and result.candidates ~= nil then
    for _, candidate in ipairs(result.candidates) do
      candidate.install = spec.install
    end
  end
  local android_package = optional_string(spec, "android_package") or package_name
  return package_version({
    name = spec.name,
    installed = {
      { kind = "android_package", package_name = android_package },
    },
    source_priority = { PROVIDER_ID },
    updates = result.candidates,
  })
end

return google_play_android
