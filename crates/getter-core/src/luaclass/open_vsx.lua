-- Open VSX Registry Lua provider (https://open-vsx.org/api/{namespace}/{name}).

local common = require("luaclass.registry_common")

local M = {}

local function resolve_coords(opts)
  if type(opts) ~= "table" then
    error("open_vsx expects a table")
  end
  local ext = common.non_empty(opts.extension)
  if ext ~= nil then
    local ns, name = string.match(ext, "^([^./]+)/([^./]+)$")
    if ns == nil then
      ns, name = string.match(ext, "^([^.]+)%.(.+)$")
    end
    if ns ~= nil and name ~= nil then
      return ns, name
    end
    error("open_vsx 'extension' must be 'namespace.name' or 'namespace/name'")
  end
  return common.require_string(opts, "namespace", "open_vsx"),
    common.require_string(opts, "name", "open_vsx")
end

function M.parse_response(data, opts)
  opts = opts or {}
  local want_platform = common.non_empty(opts.target_platform)
  local entries = {}
  local list = {}

  if type(data) == "table" then
    if type(data.extensions) == "table" then
      list = data.extensions
    elseif common.non_empty(data.version) ~= nil then
      list = { data }
    elseif #data > 0 then
      list = data
    end
  end

  for _, item in ipairs(list) do
    if type(item) == "table" and common.non_empty(item.version) ~= nil then
      local plat_ok = want_platform == nil or item.targetPlatform == nil or item.targetPlatform == want_platform
      if plat_ok then
        local artifacts = {}
        local files = type(item.files) == "table" and item.files or {}
        if common.non_empty(files.download) ~= nil then
          artifacts[#artifacts + 1] = {
            name = string.match(files.download, "([^/]+)$") or ("extension-" .. item.version .. ".vsix"),
            url = files.download,
          }
        end
        entries[#entries + 1] = {
          version = item.version,
          _prerelease = item.preRelease == true,
          artifacts = artifacts,
        }
      end
    end
  end

  return common.filter_and_sort(entries, opts)
end

function M.package_version(opts)
  local ns, name = resolve_coords(opts)
  local base_url = common.trim_trailing_slash(common.non_empty(opts.base_url) or "https://open-vsx.org")
  local target_platform = common.non_empty(opts.target_platform)
  local url = base_url .. "/api/" .. common.url_encode(ns) .. "/" .. common.url_encode(name)
  if target_platform ~= nil then
    url = url .. "/" .. common.url_encode(target_platform)
  end
  url = url .. "/all"

  local data
  if type(opts.json) == "string" then
    data = getter.json.decode(opts.json)
  else
    data = common.fetch_json({
      provider = "open_vsx",
      permission_id = opts.permission_id or "open_vsx",
      cache_key = "open_vsx:" .. ns .. "." .. name .. (target_platform and (":" .. target_platform) or ""),
      url = url,
      headers = { Accept = "application/json" },
    }).value
  end

  local candidates = M.parse_response(data, opts)
  return common.build_package("open_vsx", opts.display_name or (ns .. "." .. name), opts, function()
    return candidates
  end)
end

return M
