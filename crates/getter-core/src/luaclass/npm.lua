-- npm registry Lua provider.
--
-- Queries {registry}/{encoded_package} (default https://registry.npmjs.org),
-- supports scoped packages (@scope/pkg), dist-tag selection, prerelease
-- filtering, and descending version ordering.

local reg = require("luaclass.registry_common")

local npm = {}

local DEFAULT_REGISTRY = "https://registry.npmjs.org"
local PROVIDER_ID = "npm"

local function encode_npm_name(name)
  -- Scoped packages (@scope/pkg) encode '/' as '%2F' for registry APIs.
  return (string.gsub(name, "/", "%%2F"))
end

function npm.candidates_from_metadata(doc, spec)
  spec = spec or {}
  if type(doc) ~= "table" then
    return {}
  end
  local versions_tbl = doc.versions
  if type(versions_tbl) ~= "table" then
    return {}
  end

  local dist_tag = reg.non_empty(spec.dist_tag)
  local dist_tags = type(doc["dist-tags"]) == "table" and doc["dist-tags"] or nil
  local raw = {}

  local function push_version(ver, meta)
    local artifacts = {}
    if type(meta) == "table" and type(meta.dist) == "table" and reg.non_empty(meta.dist.tarball) then
      local url = meta.dist.tarball
      local file_name = string.match(url, "([^/]+)$") or (ver .. ".tgz")
      artifacts[1] = {
        name = file_name,
        file_name = file_name,
        url = url,
      }
    end
    raw[#raw + 1] = {
      version = ver,
      source = PROVIDER_ID,
      artifacts = artifacts,
    }
  end

  if dist_tag ~= nil and dist_tags ~= nil and reg.non_empty(dist_tags[dist_tag]) then
    local target = dist_tags[dist_tag]
    push_version(target, versions_tbl[target])
    -- Explicit dist_tag bypasses prerelease hiding unless explicitly disabled.
    local opts = {}
    for k, v in pairs(spec) do
      opts[k] = v
    end
    if opts.include_prereleases == nil and opts.use_pre_release == nil then
      opts.include_prereleases = true
    end
    return reg.filter_and_sort(raw, opts)
  end

  for ver, meta in pairs(versions_tbl) do
    if type(ver) == "string" then
      local skip = spec.skip_deprecated == true and type(meta) == "table" and reg.non_empty(meta.deprecated) ~= nil
      if not skip then
        push_version(ver, meta)
      end
    end
  end

  return reg.filter_and_sort(raw, spec)
end

function npm.candidates(spec)
  local pkg_name = reg.require_string(spec, "package", PROVIDER_ID)
  local registry = reg.trim_trailing_slash(reg.non_empty(spec.registry) or DEFAULT_REGISTRY)
  local url = registry .. "/" .. encode_npm_name(pkg_name)
  local fetched = reg.fetch_json({
    cache_key = "npm:v1:" .. registry .. ":" .. pkg_name,
    provider = PROVIDER_ID,
    url = url,
    headers = { Accept = "application/vnd.npm.install-v1+json, application/json" },
    auth_secret = spec.auth_secret,
  })
  return npm.candidates_from_metadata(fetched.value, spec)
end

function npm.package(spec)
  local pkg_name = reg.require_string(spec, "package", PROVIDER_ID)
  return reg.build_package(PROVIDER_ID, pkg_name, spec, npm.candidates)
end

return npm
