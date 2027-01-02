-- Hackage (Haskell) registry Lua provider.
--
-- Queries {base}/package/{package}/preferred (Accept: application/json) or
-- parses {base}/package/{package}.json version-status maps. Skips deprecated
-- versions by default and attaches the source tarball URL.

local reg = require("luaclass.registry_common")

local hackage = {}

local DEFAULT_BASE = "https://hackage.haskell.org"
local PROVIDER_ID = "hackage"

function hackage.candidates_from_response(doc, spec)
  spec = spec or {}
  if type(doc) ~= "table" then
    return {}
  end
  local base_url = reg.trim_trailing_slash(reg.non_empty(spec.base_url) or DEFAULT_BASE)
  local pkg_name = reg.non_empty(spec.package)
  local include_deprecated = spec.include_deprecated == true

  local versions = {}
  if type(doc["normal-version"]) == "table" then
    for _, v in ipairs(doc["normal-version"]) do
      if type(v) == "string" then
        versions[#versions + 1] = v
      end
    end
    if type(doc["unpreferred-version"]) == "table" then
      for _, v in ipairs(doc["unpreferred-version"]) do
        if type(v) == "string" then
          versions[#versions + 1] = v
        end
      end
    end
    if include_deprecated and type(doc["deprecated-version"]) == "table" then
      for _, v in ipairs(doc["deprecated-version"]) do
        if type(v) == "string" then
          versions[#versions + 1] = v
        end
      end
    end
  else
    -- Also accept /package/{pkg}.json map: { "1.0.0": "normal", "0.9": "deprecated" }
    for ver, status in pairs(doc) do
      if type(ver) == "string" and (status ~= "deprecated" or include_deprecated) then
        versions[#versions + 1] = ver
      end
    end
  end

  local raw = {}
  for _, ver in ipairs(versions) do
    local artifacts = {}
    if pkg_name ~= nil then
      local fname = pkg_name .. "-" .. ver .. ".tar.gz"
      artifacts[1] = {
        name = fname,
        file_name = fname,
        url = base_url .. "/package/" .. reg.url_encode(pkg_name .. "-" .. ver) .. "/" .. reg.url_encode(fname),
      }
    end
    raw[#raw + 1] = {
      version = ver,
      source = PROVIDER_ID,
      artifacts = artifacts,
    }
  end

  return reg.filter_and_sort(raw, spec)
end

function hackage.candidates(spec)
  local pkg_name = reg.require_string(spec, "package", PROVIDER_ID)
  local base_url = reg.trim_trailing_slash(reg.non_empty(spec.base_url) or DEFAULT_BASE)
  local url = base_url .. "/package/" .. reg.url_encode(pkg_name) .. "/preferred"
  local fetched = reg.fetch_json({
    cache_key = "hackage:v1:" .. base_url .. ":" .. pkg_name,
    provider = PROVIDER_ID,
    url = url,
    headers = { Accept = "application/json" },
    auth_secret = spec.auth_secret,
  })
  return hackage.candidates_from_response(fetched.value, spec)
end

function hackage.package(spec)
  local pkg_name = reg.require_string(spec, "package", PROVIDER_ID)
  return reg.build_package(PROVIDER_ID, pkg_name, spec, hackage.candidates)
end

return hackage
