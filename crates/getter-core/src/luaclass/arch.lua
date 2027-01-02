-- Host-independent Arch Linux (official repos JSON API + AUR RPC v5) Lua provider.

local common = require("luaclass.registry_common")

local M = {}

local function format_arch_version(pkgver, pkgrel, epoch, strip_release)
  if strip_release then
    return pkgver
  end
  local v = pkgver
  if common.non_empty(pkgrel) ~= nil then
    v = v .. "-" .. pkgrel
  end
  if epoch ~= nil and tostring(epoch) ~= "" and tostring(epoch) ~= "0" then
    v = tostring(epoch) .. ":" .. v
  end
  return v
end

local function strip_pkgrel(full_ver, strip_release)
  if not strip_release then
    return full_ver
  end
  local v = string.gsub(full_ver, "^%d+:", "")
  v = string.gsub(v, "%-[^-]+$", "")
  return v
end

function M.parse_official(data, opts)
  opts = opts or {}
  local want_repo = common.non_empty(opts.repo)
  local want_arch = common.non_empty(opts.arch)
  local strip_rel = opts.strip_release == true
  local entries = {}

  local results = type(data) == "table" and data.results or {}
  for _, item in ipairs(results) do
    if type(item) == "table" and common.non_empty(item.pkgver) ~= nil then
      local repo_ok = want_repo == nil or item.repo == want_repo
      local arch_ok = want_arch == nil or item.arch == want_arch
      if repo_ok and arch_ok then
        entries[#entries + 1] = {
          version = format_arch_version(item.pkgver, item.pkgrel, item.epoch, strip_rel),
        }
      end
    end
  end
  return common.filter_and_sort(entries, opts)
end

function M.parse_aur(data, opts)
  opts = opts or {}
  local strip_rel = opts.strip_release == true
  local entries = {}
  local results = type(data) == "table" and data.results or {}
  for _, item in ipairs(results) do
    if type(item) == "table" and common.non_empty(item.Version) ~= nil then
      entries[#entries + 1] = {
        version = strip_pkgrel(item.Version, strip_rel),
      }
    end
  end
  return common.filter_and_sort(entries, opts)
end

function M.package_version(opts)
  local pkg = common.require_string(opts, "package", "arch")
  local is_aur = opts.aur == true
  local data
  if type(opts.json) == "string" then
    data = getter.json.decode(opts.json)
  elseif is_aur then
    local base_url = common.trim_trailing_slash(common.non_empty(opts.base_url) or "https://aur.archlinux.org")
    local url = base_url .. "/rpc/v5/info?arg[]=" .. common.url_encode(pkg)
    data = common.fetch_json({
      provider = "arch",
      permission_id = opts.permission_id or "arch",
      cache_key = "arch:aur:" .. pkg,
      url = url,
      headers = { Accept = "application/json" },
    }).value
  else
    local base_url = common.trim_trailing_slash(common.non_empty(opts.base_url) or "https://archlinux.org")
    local url = base_url .. "/packages/search/json/?name=" .. common.url_encode(pkg)
    local repo = common.non_empty(opts.repo)
    if repo ~= nil then
      url = url .. "&repo=" .. common.url_encode(repo)
    end
    local arch = common.non_empty(opts.arch)
    if arch ~= nil then
      url = url .. "&arch=" .. common.url_encode(arch)
    end
    data = common.fetch_json({
      provider = "arch",
      permission_id = opts.permission_id or "arch",
      cache_key = "arch:official:" .. pkg .. ":" .. (repo or "*") .. ":" .. (arch or "*"),
      url = url,
      headers = { Accept = "application/json" },
    }).value
  end

  local candidates = is_aur and M.parse_aur(data, opts) or M.parse_official(data, opts)
  return common.build_package("arch", opts.display_name or pkg, opts, function()
    return candidates
  end)
end

return M
