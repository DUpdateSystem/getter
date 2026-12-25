local google_play_android = {}

local function require_string(table, field)
  local value = table[field]
  if type(value) ~= "string" or value == "" then
    error("google_play_android.package requires string field '" .. field .. "'")
  end
  return value
end

local function optional_string(table, field)
  local value = table[field]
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

local function google_play_update_candidates()
  if
    type(getter) ~= "table"
    or type(getter.provider) ~= "table"
    or type(getter.provider.google_play) ~= "table"
    or type(getter.provider.google_play.update_candidates) ~= "function"
  then
    error(
      "luaclass.google_play_android_apk requires operation-installed getter.provider.google_play.update_candidates"
    )
  end
  return getter.provider.google_play.update_candidates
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
  local result = google_play_update_candidates()(host_spec)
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
    source_priority = { "google_play" },
    updates = result.candidates,
  })
end

return google_play_android
