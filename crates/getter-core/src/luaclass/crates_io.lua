-- crates.io registry Lua provider.
--
-- Queries {base}/api/v1/crates/{crate} (default https://crates.io), ignores
-- yanked versions, handles semver prereleases, and attaches crate download URL
-- and SHA-256 checksum.

local reg = require("luaclass.registry_common")

local crates_io = {}

local DEFAULT_BASE = "https://crates.io"
local PROVIDER_ID = "crates_io"

function crates_io.candidates_from_response(doc, spec)
  spec = spec or {}
  if type(doc) ~= "table" or type(doc.versions) ~= "table" then
    return {}
  end
  local base_url = reg.trim_trailing_slash(reg.non_empty(spec.base_url) or DEFAULT_BASE)
  local crate_name = reg.non_empty(spec.crate) or reg.non_empty(spec.package)
    or (type(doc.crate) == "table" and reg.non_empty(doc.crate.name))
    or "crate"
  local raw = {}

  for _, v in ipairs(doc.versions) do
    if type(v) == "table" and v.yanked ~= true and reg.non_empty(v.num) ~= nil then
      local ver = v.num
      local dl_url = nil
      if reg.non_empty(v.dl_path) ~= nil then
        if string.sub(v.dl_path, 1, 1) == "/" then
          dl_url = base_url .. v.dl_path
        else
          dl_url = v.dl_path
        end
      else
        dl_url = base_url .. "/api/v1/crates/" .. reg.url_encode(crate_name) .. "/" .. reg.url_encode(ver) .. "/download"
      end
      local fname = crate_name .. "-" .. ver .. ".crate"
      raw[#raw + 1] = {
        version = ver,
        source = PROVIDER_ID,
        artifacts = {
          {
            name = fname,
            file_name = fname,
            url = dl_url,
            sha256 = reg.non_empty(v.checksum),
            size = type(v.crate_size) == "number" and v.crate_size or nil,
          },
        },
      }
    end
  end

  return reg.filter_and_sort(raw, spec)
end

function crates_io.candidates(spec)
  if type(spec) ~= "table" then
    error("crates_io expects a table")
  end
  local crate_name = reg.non_empty(spec.crate) or reg.non_empty(spec.package)
  if crate_name == nil then
    error("crates_io requires non-empty string field 'crate' (or 'package')")
  end
  local base_url = reg.trim_trailing_slash(reg.non_empty(spec.base_url) or DEFAULT_BASE)
  local url = base_url .. "/api/v1/crates/" .. reg.url_encode(crate_name)
  local fetched = reg.fetch_json({
    cache_key = "crates_io:v1:" .. base_url .. ":" .. crate_name,
    provider = PROVIDER_ID,
    url = url,
    headers = { Accept = "application/json" },
    auth_secret = spec.auth_secret,
  })
  return crates_io.candidates_from_response(fetched.value, spec)
end

function crates_io.package(spec)
  if type(spec) ~= "table" then
    error("crates_io.package expects a table")
  end
  local crate_name = reg.non_empty(spec.crate) or reg.non_empty(spec.package)
  if crate_name == nil then
    error("crates_io requires non-empty string field 'crate' (or 'package')")
  end
  return reg.build_package(PROVIDER_ID, crate_name, spec, crates_io.candidates)
end

return crates_io
