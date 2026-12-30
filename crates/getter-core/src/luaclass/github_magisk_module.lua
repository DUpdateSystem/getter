local github_magisk = {}

local function require_string(table, field)
  local value = table[field]
  if type(value) ~= "string" or value == "" then
    error("github_magisk.package requires string field '" .. field .. "'")
  end
  return value
end

local function optional_string(table, field)
  local value = table[field]
  if value == nil then
    return nil
  end
  if type(value) ~= "string" then
    error("github_magisk.package field '" .. field .. "' must be a string")
  end
  if value == "" then
    return nil
  end
  return value
end

local function optional_table(table, field)
  local value = table[field]
  if value == nil then
    return nil
  end
  if type(value) ~= "table" then
    error("github_magisk.package field '" .. field .. "' must be a table")
  end
  return value
end

local function optional_boolean(table, field)
  local value = table[field]
  if value == nil then
    return nil
  end
  if type(value) ~= "boolean" then
    error("github_magisk.package field '" .. field .. "' must be a boolean")
  end
  return value
end

local function use_lua_github_releases()
  if
    type(getter) ~= "table"
    or type(getter.http) ~= "table"
    or type(getter.http.get) ~= "function"
    or type(getter.cache) ~= "table"
    or type(getter.cache.get) ~= "function"
  then
    return false
  end
  if
    type(getter.provider) == "table"
    and type(getter.provider.github) == "table"
    and getter.provider.github.prefer_host_provider == true
  then
    return false
  end
  return true
end

local function github_release_candidates()
  if use_lua_github_releases() then
    local github_releases = require("luaclass.github_releases")
    return github_releases.release_candidates
  end
  if
    type(getter) ~= "table"
    or type(getter.provider) ~= "table"
    or type(getter.provider.github) ~= "table"
    or type(getter.provider.github.release_candidates) ~= "function"
  then
    error(
      "luaclass.github_magisk_module requires operation-installed getter.provider.github.release_candidates"
    )
  end
  return getter.provider.github.release_candidates
end

function github_magisk.package(spec)
  if type(spec) ~= "table" then
    error("github_magisk.package expects a table")
  end
  local module_id = require_string(spec, "module_id")
  local host_spec = {
    owner = require_string(spec, "owner"),
    repo = require_string(spec, "repo"),
    asset = optional_table(spec, "asset"),
    include_prereleases = optional_boolean(spec, "include_prereleases"),
    endpoint_id = optional_string(spec, "endpoint_id"),
    private = optional_boolean(spec, "private"),
    visibility = spec.visibility,
  }
  local result = github_release_candidates()(host_spec)
  if spec.install ~= nil and result.candidates ~= nil then
    for _, candidate in ipairs(result.candidates) do
      candidate.install = spec.install
    end
  end
  return package_version({
    name = spec.name,
    installed = {
      { kind = "magisk_module", module_id = module_id },
    },
    source_priority = { "github" },
    updates = result.candidates,
  })
end

return github_magisk
