-- PyPI registry Lua provider.
--
-- Queries {base}/pypi/{package}/json (default https://pypi.org), skips yanked
-- releases, supports PEP 440 prerelease filtering, and sorts versions descending.

local reg = require("luaclass.registry_common")

local pypi = {}

local DEFAULT_BASE = "https://pypi.org"
local PROVIDER_ID = "pypi"

function pypi.candidates_from_metadata(doc, spec)
  spec = spec or {}
  if type(doc) ~= "table" then
    return {}
  end
  local releases = doc.releases
  local raw = {}

  if type(releases) == "table" then
    for ver, files in pairs(releases) do
      if type(ver) == "string" and type(files) == "table" then
        local artifacts = {}
        local total_files = 0
        local non_yanked = 0
        for _, f in ipairs(files) do
          if type(f) == "table" then
            total_files = total_files + 1
            if f.yanked ~= true then
              non_yanked = non_yanked + 1
              if reg.non_empty(f.url) ~= nil then
                local fname = reg.non_empty(f.filename) or string.match(f.url, "([^/]+)$") or ver
                local sha256 = type(f.digests) == "table" and reg.non_empty(f.digests.sha256) or nil
                artifacts[#artifacts + 1] = {
                  name = fname,
                  file_name = fname,
                  url = f.url,
                  sha256 = sha256,
                  size = type(f.size) == "number" and f.size or nil,
                }
              end
            end
          end
        end
        -- Ignore releases whose files are all yanked (or completely empty).
        if non_yanked > 0 then
          raw[#raw + 1] = {
            version = ver,
            source = PROVIDER_ID,
            artifacts = artifacts,
          }
        end
      end
    end
  elseif type(doc.info) == "table" and reg.non_empty(doc.info.version) ~= nil then
    raw[1] = {
      version = doc.info.version,
      source = PROVIDER_ID,
    }
  end

  return reg.filter_and_sort(raw, spec)
end

function pypi.candidates(spec)
  local pkg_name = reg.require_string(spec, "package", PROVIDER_ID)
  local base_url = reg.trim_trailing_slash(reg.non_empty(spec.base_url) or DEFAULT_BASE)
  local url = base_url .. "/pypi/" .. reg.url_encode(pkg_name) .. "/json"
  local fetched = reg.fetch_json({
    cache_key = "pypi:v1:" .. base_url .. ":" .. string.lower(pkg_name),
    provider = PROVIDER_ID,
    url = url,
    headers = { Accept = "application/json" },
    auth_secret = spec.auth_secret,
  })
  return pypi.candidates_from_metadata(fetched.value, spec)
end

function pypi.package(spec)
  local pkg_name = reg.require_string(spec, "package", PROVIDER_ID)
  return reg.build_package(PROVIDER_ID, pkg_name, spec, pypi.candidates)
end

return pypi
