-- Packagist (PHP Composer) registry Lua provider.
--
-- Queries {base}/p2/{vendor}/{package}.json (default https://repo.packagist.org),
-- filters dev branches/prereleases by default, and attaches dist archive URLs.

local reg = require("luaclass.registry_common")

local packagist = {}

local DEFAULT_BASE = "https://repo.packagist.org"
local PROVIDER_ID = "packagist"

function packagist.candidates_from_p2(doc, spec)
  spec = spec or {}
  if type(doc) ~= "table" or type(doc.packages) ~= "table" then
    return {}
  end
  local pkg_key = reg.non_empty(spec.package)
  local entries = nil
  if pkg_key ~= nil then
    entries = doc.packages[pkg_key] or doc.packages[string.lower(pkg_key)]
  end
  if type(entries) ~= "table" then
    for _, list in pairs(doc.packages) do
      if type(list) == "table" then
        entries = list
        break
      end
    end
  end
  if type(entries) ~= "table" then
    return {}
  end

  local raw = {}
  for _, entry in ipairs(entries) do
    if type(entry) == "table" and reg.non_empty(entry.version) ~= nil then
      local ver = entry.version
      local artifacts = {}
      if type(entry.dist) == "table" and reg.non_empty(entry.dist.url) ~= nil then
        local url = entry.dist.url
        local fname = string.match(url, "([^/?#]+)$") or (ver .. ".zip")
        artifacts[1] = {
          name = fname,
          file_name = fname,
          url = url,
        }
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

function packagist.candidates(spec)
  local pkg_name = reg.require_string(spec, "package", PROVIDER_ID)
  local base_url = reg.trim_trailing_slash(reg.non_empty(spec.base_url) or DEFAULT_BASE)
  local url = base_url .. "/p2/" .. string.lower(pkg_name) .. ".json"
  local fetched = reg.fetch_json({
    cache_key = "packagist:v1:" .. base_url .. ":" .. string.lower(pkg_name),
    provider = PROVIDER_ID,
    url = url,
    headers = { Accept = "application/json" },
    auth_secret = spec.auth_secret,
  })
  return packagist.candidates_from_p2(fetched.value, spec)
end

function packagist.package(spec)
  local pkg_name = reg.require_string(spec, "package", PROVIDER_ID)
  return reg.build_package(PROVIDER_ID, pkg_name, spec, packagist.candidates)
end

return packagist
