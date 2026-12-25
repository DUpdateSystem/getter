local coolapk_android = {}

local function require_string(table, field)
  local value = table[field]
  if type(value) ~= "string" or value == "" then
    error("coolapk_android.package requires string field '" .. field .. "'")
  end
  return value
end

local function optional_string(table, field)
  local value = table[field]
  if value == nil then
    return nil
  end
  if type(value) ~= "string" then
    error("coolapk_android.package field '" .. field .. "' must be a string")
  end
  if value == "" then
    return nil
  end
  return value
end

local function coolapk_update_candidates()
  if type(getter) ~= "table"
      or type(getter.provider) ~= "table"
      or type(getter.provider.coolapk) ~= "table"
      or type(getter.provider.coolapk.update_candidates) ~= "function" then
    error("luaclass.coolapk_android_apk requires operation-installed getter.provider.coolapk.update_candidates")
  end
  return getter.provider.coolapk.update_candidates
end

function coolapk_android.package(spec)
  if type(spec) ~= "table" then
    error("coolapk_android.package expects a table")
  end
  local package_name = require_string(spec, "package_name")
  local host_spec = {
    package_name = package_name,
    endpoint_id = optional_string(spec, "endpoint_id"),
  }
  local result = coolapk_update_candidates()(host_spec)
  if spec.install ~= nil then
    for _, candidate in ipairs(result.candidates) do
      candidate.install = spec.install
    end
  end
  local android_package = optional_string(spec, "android_package") or package_name
  return package_version {
    name = spec.name,
    installed = {
      { kind = "android_package", package_name = android_package },
    },
    source_priority = { "coolapk" },
    updates = result.candidates,
  }
end

return coolapk_android
