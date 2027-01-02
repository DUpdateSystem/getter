-- Host-independent Debian package tracker Lua provider
-- (https://sources.debian.org/api/src/{package}/).

local common = require("luaclass.registry_common")

local M = {}

local function strip_debian_rev(ver, strip_release)
  if not strip_release then
    return ver
  end
  local v = string.gsub(ver, "^%d+:", "")
  v = string.gsub(v, "%-[^-]+$", "")
  return v
end

function M.parse_response(data, opts)
  opts = opts or {}
  local want_suite = common.non_empty(opts.suite)
  local strip_rel = opts.strip_release == true
  local entries = {}
  local versions = type(data) == "table" and data.versions or {}

  for _, item in ipairs(versions) do
    if type(item) == "table" and common.non_empty(item.version) ~= nil then
      local suite_ok = want_suite == nil
      if not suite_ok and type(item.suites) == "table" then
        for _, s in ipairs(item.suites) do
          if s == want_suite then
            suite_ok = true
            break
          end
        end
      end
      if suite_ok then
        entries[#entries + 1] = {
          version = strip_debian_rev(item.version, strip_rel),
        }
      end
    end
  end

  return common.filter_and_sort(entries, opts)
end

function M.package_version(opts)
  local pkg = common.require_string(opts, "package", "debian")
  local base_url = common.trim_trailing_slash(common.non_empty(opts.base_url) or "https://sources.debian.org")
  local url = base_url .. "/api/src/" .. common.url_encode(pkg) .. "/"
  local data
  if type(opts.json) == "string" then
    data = getter.json.decode(opts.json)
  else
    data = common.fetch_json({
      provider = "debian",
      permission_id = opts.permission_id or "debian",
      cache_key = "debian:" .. pkg,
      url = url,
      headers = { Accept = "application/json" },
    }).value
  end

  local candidates = M.parse_response(data, opts)
  return common.build_package("debian", opts.display_name or pkg, opts, function()
    return candidates
  end)
end

return M
