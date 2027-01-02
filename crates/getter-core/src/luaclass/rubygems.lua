-- RubyGems registry Lua provider.
--
-- Queries {base}/api/v1/versions/{gem}.json (default https://rubygems.org),
-- respects RubyGems prerelease/yanked flags, deduplicates platforms preferring
-- 'ruby', and attaches the .gem download URL and SHA-256 digest.

local reg = require("luaclass.registry_common")

local rubygems = {}

local DEFAULT_BASE = "https://rubygems.org"
local PROVIDER_ID = "rubygems"

function rubygems.candidates_from_versions(list, spec)
  spec = spec or {}
  if type(list) ~= "table" then
    return {}
  end
  local base_url = reg.trim_trailing_slash(reg.non_empty(spec.base_url) or DEFAULT_BASE)
  local gem_name = reg.non_empty(spec.gem) or reg.non_empty(spec.package)
  local target_platform = reg.non_empty(spec.platform)

  -- Prefer "ruby" platform entry when multiple platform variants share a version.
  local by_ver = {}
  local order = {}
  for _, entry in ipairs(list) do
    if type(entry) == "table" and entry.yanked ~= true and reg.non_empty(entry.number) ~= nil then
      local plat = reg.non_empty(entry.platform) or "ruby"
      if target_platform == nil or plat == target_platform then
        local ver = entry.number
        local prev = by_ver[ver]
        if prev == nil then
          by_ver[ver] = entry
          order[#order + 1] = ver
        elseif prev.platform ~= "ruby" and plat == "ruby" then
          by_ver[ver] = entry
        end
      end
    end
  end

  local raw = {}
  for _, ver in ipairs(order) do
    local entry = by_ver[ver]
    local artifacts = {}
    if gem_name ~= nil then
      local fname = gem_name .. "-" .. ver .. ".gem"
      artifacts[1] = {
        name = fname,
        file_name = fname,
        url = base_url .. "/downloads/" .. reg.url_encode(fname),
        sha256 = reg.non_empty(entry.sha),
      }
    end
    raw[#raw + 1] = {
      version = ver,
      _prerelease = entry.prerelease == true,
      source = PROVIDER_ID,
      artifacts = artifacts,
    }
  end

  return reg.filter_and_sort(raw, spec)
end

function rubygems.candidates(spec)
  if type(spec) ~= "table" then
    error("rubygems expects a table")
  end
  local gem_name = reg.non_empty(spec.gem) or reg.non_empty(spec.package)
  if gem_name == nil then
    error("rubygems requires non-empty string field 'gem' (or 'package')")
  end
  local base_url = reg.trim_trailing_slash(reg.non_empty(spec.base_url) or DEFAULT_BASE)
  local url = base_url .. "/api/v1/versions/" .. reg.url_encode(gem_name) .. ".json"
  local fetched = reg.fetch_json({
    cache_key = "rubygems:v1:" .. base_url .. ":" .. gem_name,
    provider = PROVIDER_ID,
    url = url,
    headers = { Accept = "application/json" },
    auth_secret = spec.auth_secret,
  })
  return rubygems.candidates_from_versions(fetched.value, spec)
end

function rubygems.package(spec)
  if type(spec) ~= "table" then
    error("rubygems.package expects a table")
  end
  local gem_name = reg.non_empty(spec.gem) or reg.non_empty(spec.package)
  if gem_name == nil then
    error("rubygems requires non-empty string field 'gem' (or 'package')")
  end
  return reg.build_package(PROVIDER_ID, gem_name, spec, rubygems.candidates)
end

return rubygems
