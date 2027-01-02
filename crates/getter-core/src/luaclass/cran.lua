-- CRAN (R) registry Lua provider.
--
-- Queries {base}/{package}/all (default https://crandb.r-pkg.org) and also
-- accepts single-release responses ({ Version = "..." }). Attaches the CRAN
-- source tarball URL.

local reg = require("luaclass.registry_common")

local cran = {}

local DEFAULT_BASE = "https://crandb.r-pkg.org"
local DEFAULT_MIRROR = "https://cran.r-project.org"
local PROVIDER_ID = "cran"

function cran.candidates_from_response(doc, spec)
  spec = spec or {}
  if type(doc) ~= "table" then
    return {}
  end
  local pkg_name = reg.non_empty(spec.package) or reg.non_empty(doc.name) or reg.non_empty(doc.Package)
  local mirror = reg.trim_trailing_slash(reg.non_empty(spec.cran_mirror) or DEFAULT_MIRROR)
  local raw = {}

  local function push_ver(ver)
    local artifacts = {}
    if pkg_name ~= nil then
      local fname = pkg_name .. "_" .. ver .. ".tar.gz"
      artifacts[1] = {
        name = fname,
        file_name = fname,
        url = mirror .. "/src/contrib/" .. reg.url_encode(fname),
      }
    end
    raw[#raw + 1] = {
      version = ver,
      source = PROVIDER_ID,
      artifacts = artifacts,
    }
  end

  if type(doc.versions) == "table" then
    for ver, _ in pairs(doc.versions) do
      if type(ver) == "string" and reg.non_empty(ver) ~= nil then
        push_ver(ver)
      end
    end
  elseif reg.non_empty(doc.Version) ~= nil then
    push_ver(doc.Version)
  end

  return reg.filter_and_sort(raw, spec)
end

function cran.candidates(spec)
  local pkg_name = reg.require_string(spec, "package", PROVIDER_ID)
  local base_url = reg.trim_trailing_slash(reg.non_empty(spec.base_url) or DEFAULT_BASE)
  local url = base_url .. "/" .. reg.url_encode(pkg_name) .. "/all"
  local fetched = reg.fetch_json({
    cache_key = "cran:v1:" .. base_url .. ":" .. pkg_name,
    provider = PROVIDER_ID,
    url = url,
    headers = { Accept = "application/json" },
    auth_secret = spec.auth_secret,
  })
  return cran.candidates_from_response(fetched.value, spec)
end

function cran.package(spec)
  local pkg_name = reg.require_string(spec, "package", PROVIDER_ID)
  return reg.build_package(PROVIDER_ID, pkg_name, spec, cran.candidates)
end

return cran
