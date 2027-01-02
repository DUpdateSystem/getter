-- Host-independent arbitrary RPM / YUM / DNF repository Lua provider.
-- Fetches repodata/repomd.xml -> locates primary.xml(.gz|.zst|.xz) -> parses
-- <package type="rpm"> via lazy XmlView (with pure-Lua fallback).

local common = require("luaclass.registry_common")

local M = {}

local function format_rpm_version(epoch, ver, rel, strip_release)
  if strip_release then
    return ver
  end
  local v = ver
  if common.non_empty(rel) ~= nil then
    v = v .. "-" .. rel
  end
  if common.non_empty(epoch) ~= nil and epoch ~= "0" then
    v = epoch .. ":" .. v
  end
  return v
end

function M.find_primary_href(repomd_xml)
  if type(getter) == "table" and type(getter.xml) == "table" and type(getter.xml.view) == "function" then
    local ok, view = pcall(getter.xml.view, repomd_xml)
    if ok and view ~= nil then
      local data_nodes = view:children("data")
      for i = 1, #data_nodes do
        local node = data_nodes[i]
        if node:attr("type") == "primary" then
          local loc = node:child("location")
          local href = loc and common.non_empty(loc:attr("href"))
          if href ~= nil then
            return href
          end
        end
      end
    end
  end
  local block = string.match(repomd_xml, '<data[^>]+type="primary"[^>]*>(.-)</data>')
  if block ~= nil then
    return common.non_empty(string.match(block, '<location[^>]+href="([^"]+)"'))
  end
  return nil
end

function M.parse_primary_xml(primary_xml, opts)
  opts = opts or {}
  local want_pkg = common.require_string(opts, "package", "rpm")
  local want_arch = common.non_empty(opts.arch)
  local base_url = common.trim_trailing_slash(common.non_empty(opts.base_url) or "")
  local strip_rel = opts.strip_release == true
  local entries = {}

  if type(getter) == "table" and type(getter.xml) == "table" and type(getter.xml.view) == "function" then
    local ok, view = pcall(getter.xml.view, primary_xml)
    if ok and view ~= nil then
      local pkgs = view:children("package")
      for i = 1, #pkgs do
        local node = pkgs[i]
        local name = node:child_text("name")
        if name == want_pkg then
          local arch = node:child_text("arch")
          if want_arch == nil or arch == want_arch then
            local ver_node = node:child("version")
            local ver = ver_node and common.non_empty(ver_node:attr("ver"))
            if ver ~= nil then
              local epoch = ver_node:attr("epoch")
              local rel = ver_node:attr("rel")
              local artifacts = {}
              local loc = node:child("location")
              local href = loc and common.non_empty(loc:attr("href"))
              if href ~= nil and base_url ~= "" then
                local sha256 = nil
                local csum = node:child("checksum")
                if csum ~= nil and csum:attr("type") == "sha256" then
                  sha256 = common.non_empty(csum.text)
                end
                local size_node = node:child("size")
                local size_bytes = size_node and tonumber(size_node:attr("package"))
                artifacts[#artifacts + 1] = {
                  name = string.match(href, "([^/]+)$") or href,
                  url = base_url .. "/" .. string.gsub(href, "^/+", ""),
                  sha256 = sha256,
                  size = size_bytes,
                }
              end
              entries[#entries + 1] = {
                version = format_rpm_version(epoch, ver, rel, strip_rel),
                artifacts = artifacts,
              }
            end
          end
        end
      end
      return common.filter_and_sort(entries, opts)
    end
  end

  return common.filter_and_sort(entries, opts)
end

function M.package_version(opts)
  local pkg = common.require_string(opts, "package", "rpm")
  local base_url = common.trim_trailing_slash(common.require_string(opts, "base_url", "rpm"))
  local primary_xml
  if type(opts.primary_xml) == "string" then
    primary_xml = opts.primary_xml
  else
    local repomd_url = base_url .. "/repodata/repomd.xml"
    local repomd_xml = common.fetch_text({
      provider = "rpm",
      permission_id = opts.permission_id or "rpm",
      cache_key = "rpm:repomd:" .. repomd_url,
      url = repomd_url,
    }).value
    local href = M.find_primary_href(repomd_xml)
    if href == nil then
      error("rpm: primary metadata location not found in " .. repomd_url)
    end
    local primary_url = base_url .. "/" .. string.gsub(href, "^/+", "")
    primary_xml = common.fetch_text({
      provider = "rpm",
      permission_id = opts.permission_id or "rpm",
      cache_key = "rpm:primary:" .. primary_url .. ":" .. pkg,
      url = primary_url,
      decompress = "auto",
      select_kind = "rpm",
      select_package = pkg,
    }).value
  end

  local candidates = M.parse_primary_xml(primary_xml, opts)
  return common.build_package("rpm", opts.display_name or pkg, opts, function()
    return candidates
  end)
end

return M
