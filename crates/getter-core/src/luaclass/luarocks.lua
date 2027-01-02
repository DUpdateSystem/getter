-- LuaRocks registry Lua provider.
--
-- Queries {server}/manifest.json (or manifest-{lua_version}.json, default
-- https://luarocks.org). Treats scm/dev/git/cvs rocks as prereleases while
-- preserving standard numeric rockspec revisions (e.g. 1.1.0-1) as stable.

local reg = require("luaclass.registry_common")

local luarocks = {}

local DEFAULT_SERVER = "https://luarocks.org"
local PROVIDER_ID = "luarocks"

function luarocks.candidates_from_manifest(doc, spec)
  spec = spec or {}
  if type(doc) ~= "table" or type(doc.repository) ~= "table" then
    return {}
  end
  local rock_name = reg.non_empty(spec.rock) or reg.non_empty(spec.package)
  if rock_name == nil then
    return {}
  end
  local server = reg.trim_trailing_slash(reg.non_empty(spec.server) or DEFAULT_SERVER)
  local versions_tbl = doc.repository[rock_name] or doc.repository[string.lower(rock_name)]
  if type(versions_tbl) ~= "table" then
    return {}
  end

  local raw = {}
  for ver, items in pairs(versions_tbl) do
    if type(ver) == "string" and reg.non_empty(ver) ~= nil then
      local artifacts = {}
      if type(items) == "table" then
        for _, item in ipairs(items) do
          if type(item) == "table" and reg.non_empty(item.arch) ~= nil then
            local arch = item.arch
            local fname
            if arch == "rockspec" then
              fname = rock_name .. "-" .. ver .. ".rockspec"
            else
              fname = rock_name .. "-" .. ver .. "." .. arch .. ".rock"
            end
            artifacts[#artifacts + 1] = {
              name = fname,
              file_name = fname,
              url = server .. "/" .. reg.url_encode(fname),
            }
          end
        end
      end
      raw[#raw + 1] = {
        version = ver,
        source = PROVIDER_ID,
        artifacts = artifacts,
      }
    end
  end

  return reg.filter_and_sort(raw, spec)
end

function luarocks.candidates(spec)
  if type(spec) ~= "table" then
    error("luarocks expects a table")
  end
  local rock_name = reg.non_empty(spec.rock) or reg.non_empty(spec.package)
  if rock_name == nil then
    error("luarocks requires non-empty string field 'rock' (or 'package')")
  end
  local server = reg.trim_trailing_slash(reg.non_empty(spec.server) or DEFAULT_SERVER)
  local lua_ver = reg.non_empty(spec.lua_version)
  local manifest_file = lua_ver ~= nil and ("manifest-" .. lua_ver .. ".json") or "manifest.json"
  local url = server .. "/" .. manifest_file
  local fetched = reg.fetch_json({
    cache_key = "luarocks:v1:" .. server .. ":" .. manifest_file,
    provider = PROVIDER_ID,
    url = url,
    headers = { Accept = "application/json" },
    auth_secret = spec.auth_secret,
  })
  return luarocks.candidates_from_manifest(fetched.value, spec)
end

function luarocks.package(spec)
  if type(spec) ~= "table" then
    error("luarocks.package expects a table")
  end
  local rock_name = reg.non_empty(spec.rock) or reg.non_empty(spec.package)
  if rock_name == nil then
    error("luarocks requires non-empty string field 'rock' (or 'package')")
  end
  return reg.build_package(PROVIDER_ID, rock_name, spec, luarocks.candidates)
end

return luarocks
