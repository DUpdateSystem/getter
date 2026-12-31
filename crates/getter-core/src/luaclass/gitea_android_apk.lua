local gitea_releases = require("luaclass.gitea_releases")

local gitea_android = {}

local function require_string(table, field)
  local value = table[field]
  if type(value) ~= "string" or value == "" then
    error("gitea_android.package requires string field '" .. field .. "'")
  end
  return value
end

local function optional_string(table, field)
  local value = table[field]
  if value == nil or value == "" then
    return nil
  end
  if type(value) ~= "string" then
    error("gitea_android.package field '" .. field .. "' must be a string")
  end
  return value
end

local function optional_table(table, field)
  local value = table[field]
  if value == nil then
    return nil
  end
  if type(value) ~= "table" then
    error("gitea_android.package field '" .. field .. "' must be a table")
  end
  return value
end

local function optional_boolean(table, field)
  local value = table[field]
  if value == nil then
    return nil
  end
  if type(value) ~= "boolean" then
    error("gitea_android.package field '" .. field .. "' must be a boolean")
  end
  return value
end

function gitea_android.package(spec)
  if type(spec) ~= "table" then
    error("gitea_android.package expects a table")
  end
  local host_spec = {
    owner = require_string(spec, "owner"),
    repo = require_string(spec, "repo"),
    provider = optional_string(spec, "provider"),
    host = optional_string(spec, "host"),
    api_base_url = optional_string(spec, "api_base_url"),
    web_base_url = optional_string(spec, "web_base_url"),
    asset = optional_table(spec, "asset"),
    apk_only = spec.asset == nil,
    include_prerelease = optional_boolean(spec, "include_prerelease"),
    include_draft = optional_boolean(spec, "include_draft"),
    allow_source_archive_fallback = optional_boolean(spec, "allow_source_archive_fallback"),
    private = optional_boolean(spec, "private"),
    visibility = spec.visibility,
  }
  local result = gitea_releases.release_candidates(host_spec)
  local candidates = result.candidates or {}
  if spec.install ~= nil then
    for _, candidate in ipairs(candidates) do
      candidate.install = spec.install
    end
  end
  local package = {
    name = spec.name,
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

return gitea_android
