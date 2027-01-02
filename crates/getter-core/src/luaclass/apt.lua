-- Host-independent arbitrary APT repository Lua provider.
-- Fetches Packages / Packages.gz / Packages.xz over HTTP with transparent
-- host decompression and parses RFC822/Deb822 stanzas in pure Lua.

local common = require("luaclass.registry_common")

local M = {}

local function strip_deb_rev(ver, strip_release)
  if not strip_release then
    return ver
  end
  local v = string.gsub(ver, "^%d+:", "")
  v = string.gsub(v, "%-[^-]+$", "")
  return v
end

function M.parse_packages_index(index_text, opts)
  opts = opts or {}
  local want_pkg = common.require_string(opts, "package", "apt")
  local base_url = common.trim_trailing_slash(common.non_empty(opts.base_url) or "")
  local strip_rel = opts.strip_release == true
  local entries = {}

  local current = {}
  local function flush()
    if current["Package"] == want_pkg and common.non_empty(current["Version"]) ~= nil then
      local ver = strip_deb_rev(current["Version"], strip_rel)
      local artifacts = {}
      local filename = common.non_empty(current["Filename"])
      if filename ~= nil and base_url ~= "" then
        local url = base_url .. "/" .. string.gsub(filename, "^/+", "")
        artifacts[#artifacts + 1] = {
          name = string.match(filename, "([^/]+)$") or filename,
          url = url,
          sha256 = common.non_empty(current["SHA256"]),
          size = tonumber(current["Size"]),
        }
      end
      entries[#entries + 1] = {
        version = ver,
        artifacts = artifacts,
      }
    end
    current = {}
  end

  for line in string.gmatch(index_text .. "\n", "(.-)\r?\n") do
    if line == "" then
      flush()
    elseif string.sub(line, 1, 1) ~= " " and string.sub(line, 1, 1) ~= "\t" then
      local key, val = string.match(line, "^([A-Za-z0-9%-]+):%s*(.*)$")
      if key ~= nil then
        current[key] = common.trim(val)
      end
    end
  end
  flush()

  return common.filter_and_sort(entries, opts)
end

function M.package_version(opts)
  local pkg = common.require_string(opts, "package", "apt")
  local base_url = common.trim_trailing_slash(common.require_string(opts, "base_url", "apt"))
  local index_text
  if type(opts.packages_text) == "string" then
    index_text = opts.packages_text
  else
    local suite = common.non_empty(opts.suite) or "stable"
    local component = common.non_empty(opts.component) or "main"
    local arch = common.non_empty(opts.arch) or "amd64"
    local comp = common.non_empty(opts.compression) or "gz"
    local suffix = ""
    if comp == "gz" or comp == "gzip" then
      suffix = ".gz"
    elseif comp == "xz" then
      suffix = ".xz"
    end
    local url
    if opts.flat == true then
      url = base_url .. "/Packages" .. suffix
    else
      url = base_url .. "/dists/" .. suite .. "/" .. component .. "/binary-" .. arch .. "/Packages" .. suffix
    end
    index_text = common.fetch_text({
      provider = "apt",
      permission_id = opts.permission_id or "apt",
      cache_key = "apt:" .. url .. ":" .. pkg,
      url = url,
      decompress = "auto",
      select_kind = "apt",
      select_package = pkg,
    }).value
  end

  local candidates = M.parse_packages_index(index_text, opts)
  return common.build_package("apt", opts.display_name or pkg, opts, function()
    return candidates
  end)
end

return M
