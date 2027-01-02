-- Sparkle XML RSS appcast Lua provider.
-- Parses <item>/<enclosure> sparkle:shortVersionString, sparkle:version,
-- url, length, sparkle:edSignature, sparkle:os, and channel using lazy XmlView
-- when available (with a pure-Lua XML fallback).

local common = require("luaclass.registry_common")

local M = {}

local function unescape_xml(s)
  if type(s) ~= "string" then
    return nil
  end
  s = string.gsub(s, "&amp;", "&")
  s = string.gsub(s, "&lt;", "<")
  s = string.gsub(s, "&gt;", ">")
  s = string.gsub(s, "&quot;", '"')
  s = string.gsub(s, "&apos;", "'")
  return s
end

local function parse_attrs(tag_str)
  local attrs = {}
  for name, val in string.gmatch(tag_str, '([%w_%-:.]+)%s*=%s*"([^"]*)"') do
    attrs[name] = unescape_xml(val)
    local short = string.match(name, ":([^:]+)$")
    if short ~= nil and attrs[short] == nil then
      attrs[short] = attrs[name]
    end
  end
  for name, val in string.gmatch(tag_str, "([%w_%-:.]+)%s*=%s*'([^']*)'") do
    attrs[name] = unescape_xml(val)
    local short = string.match(name, ":([^:]+)$")
    if short ~= nil and attrs[short] == nil then
      attrs[short] = attrs[name]
    end
  end
  return attrs
end

local function extract_tag_text(block, tag_name)
  local escaped = string.gsub(tag_name, "([%-%.%+%[%]%(%)%$%^%%%?%*])", "%%%1")
  local val = string.match(block, "<" .. escaped .. "[^>]*>(.-)</" .. escaped .. ">")
  if val == nil then
    return nil
  end
  val = string.gsub(val, "^<!%[CDATA%[(.*)%]%]>$", "%1")
  return common.non_empty(unescape_xml(val))
end

function M.parse_appcast(xml_text, opts)
  opts = opts or {}
  local want_os = common.non_empty(opts.os)
  local want_channel = common.non_empty(opts.channel)
  local entries = {}

  -- Use lazy XmlView when available to validate and traverse RSS channel/item elements.
  local used_xml_view = false
  if type(getter) == "table" and type(getter.xml) == "table" and type(getter.xml.view) == "function" then
    local ok, view = pcall(getter.xml.view, xml_text)
    if ok and view ~= nil then
      used_xml_view = true
      local channel = view:child("channel")
      local items = channel and channel:children("item")
      if items ~= nil then
        for i = 1, #items do
          local item = items[i]
          local enc = item:child("enclosure")
          local item_channel = nil
          local ch_node = item:child("channel")
          if ch_node ~= nil then
            item_channel = common.non_empty(ch_node.text)
          end
          local short_ver = nil
          local build_ver = nil
          local sv_node = item:child("shortVersionString")
          if sv_node ~= nil then
            short_ver = common.non_empty(sv_node.text)
          end
          local v_node = item:child("version")
          if v_node ~= nil then
            build_ver = common.non_empty(v_node.text)
          end
          local enc_url = nil
          local enc_len = nil
          local enc_os = nil
          if enc ~= nil then
            short_ver = short_ver or common.non_empty(enc:attr("shortVersionString"))
            build_ver = build_ver or common.non_empty(enc:attr("version"))
            enc_url = common.non_empty(enc:attr("url"))
            enc_len = tonumber(enc:attr("length"))
            enc_os = common.non_empty(enc:attr("os"))
          end
          local ver = short_ver or build_ver
          local os_ok = want_os == nil or enc_os == nil or string.lower(enc_os) == string.lower(want_os)
          local ch_ok = want_channel == nil or (item_channel ~= nil and string.lower(item_channel) == string.lower(want_channel))
          if ver ~= nil and os_ok and ch_ok then
            local artifacts = {}
            if enc_url ~= nil then
              artifacts[#artifacts + 1] = {
                name = string.match(enc_url, "([^/]+)$") or ("release-" .. ver),
                url = enc_url,
                size = enc_len,
              }
            end
            entries[#entries + 1] = {
              version = ver,
              channel = item_channel,
              artifacts = artifacts,
            }
          end
        end
      end
    end
  end

  if not used_xml_view then
    for item_body in string.gmatch(xml_text, "<item[%s>](.-)</item>") do
      local item_channel = extract_tag_text(item_body, "sparkle:channel")
      local short_ver = extract_tag_text(item_body, "sparkle:shortVersionString")
      local build_ver = extract_tag_text(item_body, "sparkle:version")
      local enc_tag = string.match(item_body, "<enclosure%s+([^>]+)>")
      local enc_url, enc_len, enc_os = nil, nil, nil
      if enc_tag ~= nil then
        local attrs = parse_attrs(enc_tag)
        short_ver = short_ver or common.non_empty(attrs["sparkle:shortVersionString"] or attrs["shortVersionString"])
        build_ver = build_ver or common.non_empty(attrs["sparkle:version"] or attrs["version"])
        enc_url = common.non_empty(attrs["url"])
        enc_len = tonumber(attrs["length"])
        enc_os = common.non_empty(attrs["sparkle:os"] or attrs["os"])
      end
      local ver = short_ver or build_ver
      local os_ok = want_os == nil or enc_os == nil or string.lower(enc_os) == string.lower(want_os)
      local ch_ok = want_channel == nil or (item_channel ~= nil and string.lower(item_channel) == string.lower(want_channel))
      if ver ~= nil and os_ok and ch_ok then
        local artifacts = {}
        if enc_url ~= nil then
          artifacts[#artifacts + 1] = {
            name = string.match(enc_url, "([^/]+)$") or ("release-" .. ver),
            url = enc_url,
            size = enc_len,
          }
        end
        entries[#entries + 1] = {
          version = ver,
          channel = item_channel,
          artifacts = artifacts,
        }
      end
    end
  end

  return common.filter_and_sort(entries, opts)
end

function M.package_version(opts)
  local url = common.require_string(opts, "url", "sparkle")
  local xml_text
  if type(opts.xml) == "string" then
    xml_text = opts.xml
  else
    xml_text = common.fetch_text({
      provider = "sparkle",
      permission_id = opts.permission_id or "sparkle",
      cache_key = "sparkle:" .. url,
      url = url,
      headers = { Accept = "application/rss+xml, application/xml, text/xml" },
    }).value
  end
  local candidates = M.parse_appcast(xml_text, opts)
  return common.build_package("sparkle", opts.display_name or url, opts, function()
    return candidates
  end)
end

return M
