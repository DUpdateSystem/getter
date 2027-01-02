-- MetaCPAN (Perl CPAN) registry Lua provider.
--
-- Queries {base}/v1/release/{distribution} (default https://fastapi.metacpan.org)
-- or _search when all_versions = true. Treats maturity == "developer" and
-- underscore trial versions (e.g. 1.23_01) as prereleases.

local reg = require("luaclass.registry_common")

local cpan = {}

local DEFAULT_BASE = "https://fastapi.metacpan.org"
local PROVIDER_ID = "cpan"

local function push_release(raw, rel)
  if type(rel) ~= "table" then
    return
  end
  local ver = rel.version ~= nil and tostring(rel.version) or nil
  if reg.non_empty(ver) == nil then
    return
  end
  local artifacts = {}
  if reg.non_empty(rel.download_url) ~= nil then
    local url = rel.download_url
    local fname = reg.non_empty(rel.archive) or string.match(url, "([^/]+)$") or ver
    artifacts[1] = {
      name = fname,
      file_name = fname,
      url = url,
    }
  end
  raw[#raw + 1] = {
    version = ver,
    _prerelease = rel.maturity == "developer",
    source = PROVIDER_ID,
    artifacts = artifacts,
  }
end

function cpan.candidates_from_response(doc, spec)
  spec = spec or {}
  if type(doc) ~= "table" then
    return {}
  end
  local raw = {}
  if type(doc.hits) == "table" and type(doc.hits.hits) == "table" then
    for _, hit in ipairs(doc.hits.hits) do
      if type(hit) == "table" then
        push_release(raw, hit._source or hit)
      end
    end
  else
    push_release(raw, doc)
  end
  return reg.filter_and_sort(raw, spec)
end

function cpan.candidates(spec)
  if type(spec) ~= "table" then
    error("cpan expects a table")
  end
  local dist = reg.non_empty(spec.distribution) or reg.non_empty(spec.package)
  if dist == nil then
    error("cpan requires non-empty string field 'distribution' (or 'package')")
  end
  local base_url = reg.trim_trailing_slash(reg.non_empty(spec.base_url) or DEFAULT_BASE)
  local url
  local cache_key
  if spec.all_versions == true then
    url = base_url .. "/v1/release/_search?q=distribution:" .. reg.url_encode(dist) .. "&size=50"
    cache_key = "cpan:search:v1:" .. base_url .. ":" .. dist
  else
    url = base_url .. "/v1/release/" .. reg.url_encode(dist)
    cache_key = "cpan:release:v1:" .. base_url .. ":" .. dist
  end
  local fetched = reg.fetch_json({
    cache_key = cache_key,
    provider = PROVIDER_ID,
    url = url,
    headers = { Accept = "application/json" },
    auth_secret = spec.auth_secret,
  })
  return cpan.candidates_from_response(fetched.value, spec)
end

function cpan.package(spec)
  if type(spec) ~= "table" then
    error("cpan.package expects a table")
  end
  local dist = reg.non_empty(spec.distribution) or reg.non_empty(spec.package)
  if dist == nil then
    error("cpan requires non-empty string field 'distribution' (or 'package')")
  end
  return reg.build_package(PROVIDER_ID, dist, spec, cpan.candidates)
end

return cpan
