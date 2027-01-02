-- Host-independent Ubuntu Launchpad archive Lua provider.

local common = require("luaclass.registry_common")

local M = {}

local function strip_ubuntu_rev(ver, strip_release)
  if not strip_release then
    return ver
  end
  local v = string.gsub(ver, "^%d+:", "")
  v = string.gsub(v, "%-[^-]+$", "")
  return v
end

function M.parse_response(data, opts)
  opts = opts or {}
  local want_series = common.non_empty(opts.suite) or common.non_empty(opts.distro_series)
  local want_pocket = common.non_empty(opts.pocket)
  local strip_rel = opts.strip_release == true
  local entries = {}
  local items = type(data) == "table" and data.entries or {}

  for _, item in ipairs(items) do
    if type(item) == "table" and common.non_empty(item.source_package_version) ~= nil then
      local series_ok = want_series == nil
      if not series_ok and type(item.distro_series_link) == "string" then
        series_ok = string.sub(item.distro_series_link, -(#want_series + 1)) == ("/" .. want_series)
      end
      local pocket_ok = want_pocket == nil or item.pocket == want_pocket
      if series_ok and pocket_ok then
        entries[#entries + 1] = {
          version = strip_ubuntu_rev(item.source_package_version, strip_rel),
        }
      end
    end
  end

  return common.filter_and_sort(entries, opts)
end

function M.package_version(opts)
  local pkg = common.require_string(opts, "package", "ubuntu")
  local base_url = common.trim_trailing_slash(common.non_empty(opts.base_url) or "https://api.launchpad.net")
  local url = base_url
    .. "/1.0/ubuntu/+archive/primary?ws.op=getPublishedSources&exact_match=true&status=Published&source_name="
    .. common.url_encode(pkg)
  local data
  if type(opts.json) == "string" then
    data = getter.json.decode(opts.json)
  else
    data = common.fetch_json({
      provider = "ubuntu",
      permission_id = opts.permission_id or "ubuntu",
      cache_key = "ubuntu:" .. pkg,
      url = url,
      headers = { Accept = "application/json" },
    }).value
  end

  local candidates = M.parse_response(data, opts)
  return common.build_package("ubuntu", opts.display_name or pkg, opts, function()
    return candidates
  end)
end

return M
