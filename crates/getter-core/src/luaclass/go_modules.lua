-- Go module proxy Lua provider.
--
-- Queries {proxy}/{escaped_module}/@v/list (default https://proxy.golang.org),
-- with fallback to @latest. Escapes uppercase characters per the Go module
-- proxy protocol ('A' -> '!a'), handles prereleases and pseudo-versions, and
-- attaches the module .zip artifact URL.

local reg = require("luaclass.registry_common")

local go_modules = {}

local DEFAULT_PROXY = "https://proxy.golang.org"
local PROVIDER_ID = "go_modules"

function go_modules.escape_module_path(path)
  return (string.gsub(path, "([A-Z])", function(c)
    return "!" .. string.lower(c)
  end))
end

local function make_candidate(ver, proxy, escaped_mod)
  local fname = ver .. ".zip"
  local url = proxy .. "/" .. escaped_mod .. "/@v/" .. reg.url_encode(ver) .. ".zip"
  return {
    version = ver,
    source = PROVIDER_ID,
    artifacts = {
      {
        name = fname,
        file_name = fname,
        url = url,
      },
    },
  }
end

function go_modules.candidates_from_list(text, spec)
  spec = spec or {}
  if type(text) ~= "string" then
    return {}
  end
  local mod_path = reg.non_empty(spec.module) or reg.non_empty(spec.package) or ""
  local proxy = reg.trim_trailing_slash(reg.non_empty(spec.proxy) or DEFAULT_PROXY)
  local escaped = go_modules.escape_module_path(mod_path)
  local raw = {}

  for line in string.gmatch(text .. "\n", "([^\r\n]*)\r?\n") do
    local ver = reg.trim(line)
    if ver ~= "" then
      if mod_path ~= "" then
        raw[#raw + 1] = make_candidate(ver, proxy, escaped)
      else
        raw[#raw + 1] = { version = ver, source = PROVIDER_ID }
      end
    end
  end

  return reg.filter_and_sort(raw, spec)
end

function go_modules.candidates_from_latest(doc, spec)
  spec = spec or {}
  if type(doc) ~= "table" or reg.non_empty(doc.Version) == nil then
    return {}
  end
  local mod_path = reg.non_empty(spec.module) or reg.non_empty(spec.package) or ""
  local proxy = reg.trim_trailing_slash(reg.non_empty(spec.proxy) or DEFAULT_PROXY)
  local escaped = go_modules.escape_module_path(mod_path)
  local raw = {}
  if mod_path ~= "" then
    raw[1] = make_candidate(doc.Version, proxy, escaped)
  else
    raw[1] = { version = doc.Version, source = PROVIDER_ID }
  end
  return reg.filter_and_sort(raw, spec)
end

function go_modules.candidates(spec)
  if type(spec) ~= "table" then
    error("go_modules expects a table")
  end
  local mod_path = reg.non_empty(spec.module) or reg.non_empty(spec.package)
  if mod_path == nil then
    error("go_modules requires non-empty string field 'module' (or 'package')")
  end
  local proxy = reg.trim_trailing_slash(reg.non_empty(spec.proxy) or DEFAULT_PROXY)
  local escaped = go_modules.escape_module_path(mod_path)
  if spec.mode == "latest" then
    local fetched = reg.fetch_json({
      cache_key = "go_modules:latest:v1:" .. proxy .. ":" .. mod_path,
      provider = PROVIDER_ID,
      url = proxy .. "/" .. escaped .. "/@latest",
      auth_secret = spec.auth_secret,
    })
    return go_modules.candidates_from_latest(fetched.value, spec)
  end

  local fetched = reg.fetch_text({
    cache_key = "go_modules:list:v1:" .. proxy .. ":" .. mod_path,
    provider = PROVIDER_ID,
    url = proxy .. "/" .. escaped .. "/@v/list",
    auth_secret = spec.auth_secret,
  })
  local list_cands = go_modules.candidates_from_list(fetched.value, spec)
  if #list_cands > 0 then
    return list_cands
  end
  local latest = reg.fetch_json({
    cache_key = "go_modules:latest:v1:" .. proxy .. ":" .. mod_path,
    provider = PROVIDER_ID,
    url = proxy .. "/" .. escaped .. "/@latest",
    auth_secret = spec.auth_secret,
  })
  return go_modules.candidates_from_latest(latest.value, spec)
end

function go_modules.package(spec)
  if type(spec) ~= "table" then
    error("go_modules.package expects a table")
  end
  local mod_path = reg.non_empty(spec.module) or reg.non_empty(spec.package)
  if mod_path == nil then
    error("go_modules requires non-empty string field 'module' (or 'package')")
  end
  return reg.build_package(PROVIDER_ID, mod_path, spec, go_modules.candidates)
end

return go_modules
