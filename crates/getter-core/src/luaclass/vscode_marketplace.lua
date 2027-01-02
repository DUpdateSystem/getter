-- Visual Studio Code Marketplace Lua provider.
-- Queries https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery
-- via HTTP POST (extension = "publisher.name").

local common = require("luaclass.registry_common")
local http_cache = require("luaclass.http_cache")

local M = {}

local function resolve_extension_id(opts)
  if type(opts) ~= "table" then
    error("vscode_marketplace expects a table")
  end
  local ext = common.non_empty(opts.extension)
  if ext ~= nil then
    return ext
  end
  local pub = common.require_string(opts, "publisher", "vscode_marketplace")
  local name = common.require_string(opts, "name", "vscode_marketplace")
  return pub .. "." .. name
end

local function is_vs_prerelease(ver_obj)
  if type(ver_obj.properties) ~= "table" then
    return false
  end
  for _, prop in ipairs(ver_obj.properties) do
    if type(prop) == "table" and prop.key == "Microsoft.VisualStudio.Code.PreRelease" then
      return tostring(prop.value) == "true"
    end
  end
  return false
end

local function find_vsix_url(ver_obj)
  if type(ver_obj.files) ~= "table" then
    return nil
  end
  for _, f in ipairs(ver_obj.files) do
    if type(f) == "table" and f.assetType == "Microsoft.VisualStudio.Services.VSIXPackage" and common.non_empty(f.source) then
      return f.source
    end
  end
  return nil
end

function M.parse_response(data, opts)
  opts = opts or {}
  local want_platform = common.non_empty(opts.target_platform)
  local entries = {}
  local results = type(data) == "table" and data.results
  local first_res = type(results) == "table" and results[1]
  local extensions = type(first_res) == "table" and first_res.extensions
  local ext = type(extensions) == "table" and extensions[1]
  local versions = type(ext) == "table" and ext.versions

  for _, v in ipairs(versions or {}) do
    if type(v) == "table" and common.non_empty(v.version) ~= nil then
      local plat_ok = want_platform == nil or v.targetPlatform == nil or v.targetPlatform == want_platform
      if plat_ok then
        local artifacts = {}
        local vsix = find_vsix_url(v)
        if vsix ~= nil then
          artifacts[#artifacts + 1] = {
            name = (opts.extension or "extension") .. "-" .. v.version .. ".vsix",
            url = vsix,
          }
        end
        entries[#entries + 1] = {
          version = v.version,
          _prerelease = is_vs_prerelease(v),
          artifacts = artifacts,
        }
      end
    end
  end

  return common.filter_and_sort(entries, opts)
end

function M.package_version(opts)
  local ext_id = resolve_extension_id(opts)
  local base_url = common.trim_trailing_slash(common.non_empty(opts.base_url) or "https://marketplace.visualstudio.com")
  local url = base_url .. "/_apis/public/gallery/extensionquery"
  local data
  if type(opts.json) == "string" then
    data = getter.json.decode(opts.json)
  else
    local body = string.format(
      '{"filters":[{"criteria":[{"filterType":7,"value":"%s"}]}],"flags":103}',
      string.gsub(ext_id, '"', '\"')
    )
    local res = http_cache.fetch({
      provider = "vscode_marketplace",
      permission_id = opts.permission_id or "vscode_marketplace",
      cache_key = "vscode_marketplace:" .. base_url .. ":" .. ext_id,
      url = url,
      method = "POST",
      body = body,
      headers = {
        Accept = "application/json;api-version=3.0-preview.1",
        ["Content-Type"] = "application/json",
      },
      parse = function(raw)
        return getter.json.decode(raw)
      end,
    })
    data = res.value
  end

  local candidates = M.parse_response(data, opts)
  return common.build_package("vscode_marketplace", opts.display_name or ext_id, opts, function()
    return candidates
  end)
end

return M
