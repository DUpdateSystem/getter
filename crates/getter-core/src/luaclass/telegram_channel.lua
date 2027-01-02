-- Two-layer Telegram Channel software source provider.
--
-- The Rust host provides only the raw transport primitive
-- (`getter_builtin.provider.telegram.fetch_messages`, backed by MTProto or
-- anonymous `t.me/s/` scraping). File/message filtering, version & ABI-suffix
-- extraction, `telegram-file://` URL assembly, and candidate construction live
-- here in Lua.

local telegram_channel = {}

local TELEGRAM_MY_APPS_URL = "https://my.telegram.org/apps"
local DEFAULT_VER_REGEX = "(?i)(?:^|[^0-9a-z])v?(\\d+\\.\\d+(?:\\.\\d+)?(?:[-._+][0-9a-z][0-9a-z.-]*)?)"

local EXTENSION_SUFFIXES = {
  ".tar.gz",
  ".tar.xz",
  ".tar.zst",
  ".appimage",
  ".apk",
  ".apks",
  ".xapk",
  ".aab",
  ".exe",
  ".msi",
  ".dmg",
  ".pkg",
  ".deb",
  ".rpm",
  ".zip",
  ".7z",
  ".tgz",
}

local ABI_SUFFIXES = {
  "-release",
  "-debug",
  "-arm64-v8a",
  "-armeabi-v7a",
  "-x86_64",
  "-aarch64",
  "-arm64",
  "-x86",
  "-universal",
  "_arm64",
  "_x86_64",
}

local function trim(s)
  return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

local function require_string(tbl, field)
  local value = tbl[field]
  if type(value) ~= "string" or trim(value) == "" then
    error("telegram_channel requires non-empty string field '" .. field .. "'")
  end
  return trim(value)
end

local function optional_string(tbl, field)
  local value = tbl[field]
  if value == nil or value == "" then
    return nil
  end
  if type(value) ~= "string" then
    error("telegram_channel field '" .. field .. "' must be a string")
  end
  return value
end

local function resolve_fetch_messages()
  if
    type(getter_builtin) == "table"
    and type(getter_builtin.provider) == "table"
    and type(getter_builtin.provider.telegram) == "table"
    and type(getter_builtin.provider.telegram.fetch_messages) == "function"
  then
    return getter_builtin.provider.telegram.fetch_messages
  end
  if
    type(getter) == "table"
    and type(getter.provider) == "table"
    and type(getter.provider.telegram) == "table"
    and type(getter.provider.telegram.fetch_messages) == "function"
  then
    return getter.provider.telegram.fetch_messages
  end
  error("luaclass.telegram_channel requires operation-installed getter_builtin.provider.telegram.fetch_messages")
end

local function regex_is_match(pattern, text)
  if type(getter) == "table"
      and type(getter.regex) == "table"
      and type(getter.regex.is_match) == "function" then
    return getter.regex.is_match(pattern, text)
  end
  return string.find(text, pattern) ~= nil
end

local function regex_captures(pattern, text)
  if type(getter) == "table"
      and type(getter.regex) == "table"
      and type(getter.regex.captures) == "function" then
    return getter.regex.captures(pattern, text)
  end
  return nil
end

local function ends_with_ci(s, suffix)
  if #s <= #suffix then
    return false
  end
  return string.lower(string.sub(s, -#suffix)) == string.lower(suffix)
end

local function strip_known_extension_suffix(s)
  local cur = s
  for _, suf in ipairs(EXTENSION_SUFFIXES) do
    if ends_with_ci(cur, suf) then
      cur = string.sub(cur, 1, #cur - #suf)
      break
    end
  end
  while true do
    local changed = false
    for _, suf in ipairs(ABI_SUFFIXES) do
      if ends_with_ci(cur, suf) then
        cur = string.sub(cur, 1, #cur - #suf)
        changed = true
        break
      end
    end
    if not changed then
      break
    end
  end
  return cur
end

local function extract_version(filename, caption, version_regex)
  local haystacks = { filename or "", caption or "" }
  if type(version_regex) == "string" and trim(version_regex) ~= "" then
    local pat = trim(version_regex)
    for _, haystack in ipairs(haystacks) do
      local caps = regex_captures(pat, haystack)
      if type(caps) == "table" then
        local matched = caps[1] or caps[0]
        if type(matched) == "string" then
          local t = trim(matched)
          if t ~= "" then
            return t
          end
        end
      end
    end
    return nil
  end

  for _, haystack in ipairs(haystacks) do
    local caps = regex_captures(DEFAULT_VER_REGEX, haystack)
    local raw = type(caps) == "table" and caps[1] or nil
    if raw == nil and (type(getter) ~= "table" or type(getter.regex) ~= "table" or type(getter.regex.captures) ~= "function") then
      raw = string.match(haystack, "[vV]?(%d+%.%d+%.?%d*[%-%._%+0-9A-Za-z]*)")
    end
    if type(raw) == "string" and raw ~= "" then
      local v = string.gsub(raw, "[%.%-%_]+$", "")
      local cleaned = strip_known_extension_suffix(v)
      if cleaned ~= "" then
        return cleaned
      end
    end
  end
  return nil
end

local function filename_from_url(url)
  local path = string.match(url, "^([^?#]+)") or url
  local last = string.match(path, "([^/]+)$")
  if last == nil or last == "" then
    return "download"
  end
  return last
end

local function encode_url_segment(input)
  return (string.gsub(input, "([^A-Za-z0-9%-%_%.%~])", function(c)
    return string.format("%%%02X", string.byte(c))
  end))
end

local function build_telegram_file_url(channel_key, message_id, filename)
  return "telegram-file://"
    .. channel_key
    .. "/"
    .. tostring(message_id)
    .. "/"
    .. encode_url_segment(filename)
end

-- Pure Lua policy: turns raw channel messages into Telegram update candidates.
function telegram_channel.candidates_from_messages(messages, opts)
  if type(opts) ~= "table" then
    error("telegram_channel.candidates_from_messages expects an options table")
  end
  local channel_key = opts.channel_key or "telegram"
  local channel_display = opts.channel_display or channel_key
  local active_mode = opts.active_mode == "mtproto" and "mtproto" or "anonymous"
  local file_regex = optional_string(opts, "file_regex")
  if file_regex ~= nil then
    file_regex = trim(file_regex)
    if file_regex == "" then
      file_regex = nil
    end
  end
  local version_regex = optional_string(opts, "version_regex")
  if version_regex ~= nil then
    version_regex = trim(version_regex)
    if version_regex == "" then
      version_regex = nil
    end
  end

  if file_regex ~= nil then
    regex_is_match(file_regex, "")
  end
  if version_regex ~= nil then
    regex_captures(version_regex, "")
  end

  local candidates = {}

  for _, msg in ipairs(messages or {}) do
    local msg_id = msg.message_id
    local text = type(msg.text) == "string" and msg.text or ""
    local post_url = msg.post_url or ""
    local ext_urls = msg.external_urls or {}
    local doc_name = msg.document_name
    local handled_doc = false

    if type(doc_name) == "string" and doc_name ~= "" then
      if file_regex == nil or regex_is_match(file_regex, doc_name) then
        handled_doc = true
        local version = extract_version(doc_name, text, version_regex)
          or ("msg-" .. tostring(msg_id))
        local changelog = text ~= "" and text or nil

        if active_mode == "mtproto" then
          candidates[#candidates + 1] = {
            version = version,
            url = build_telegram_file_url(channel_key, msg_id, doc_name),
            filename = doc_name,
            post_url = post_url,
            message_id = msg_id,
            source = "telegram",
            telegram_mode = active_mode,
            telegram_track_only = false,
            download_available = true,
            size_bytes = msg.document_size_bytes,
            size_display = msg.document_size_display,
            timestamp = msg.timestamp,
            changelog = changelog,
          }
        else
          local matching_ext = nil
          for _, u in ipairs(ext_urls) do
            local fname = filename_from_url(u)
            if file_regex == nil or regex_is_match(file_regex, fname) or regex_is_match(file_regex, u) then
              matching_ext = u
              break
            end
          end
          if matching_ext ~= nil then
            candidates[#candidates + 1] = {
              version = version,
              url = matching_ext,
              filename = doc_name,
              post_url = post_url,
              message_id = msg_id,
              source = "telegram",
              telegram_mode = active_mode,
              telegram_track_only = false,
              download_available = true,
              size_bytes = msg.document_size_bytes,
              size_display = msg.document_size_display,
              timestamp = msg.timestamp,
              changelog = changelog,
            }
          else
            candidates[#candidates + 1] = {
              version = version,
              url = post_url,
              filename = doc_name,
              post_url = post_url,
              message_id = msg_id,
              source = "telegram",
              telegram_mode = active_mode,
              telegram_track_only = true,
              download_available = false,
              size_bytes = msg.document_size_bytes,
              size_display = msg.document_size_display,
              timestamp = msg.timestamp,
              changelog = changelog,
              remediation_hint = "Anonymous t.me/s/ mode cannot download Telegram attachments directly. Switch to MTProto mode (Recommended) and enter your own api_id & api_hash from "
                .. TELEGRAM_MY_APPS_URL
                .. " for direct resumable downloads, or open the Telegram post.",
            }
          end
        end
      end
    end

    if not handled_doc then
      for _, ext_url in ipairs(ext_urls) do
        local fname = filename_from_url(ext_url)
        if file_regex == nil or regex_is_match(file_regex, fname) or regex_is_match(file_regex, ext_url) then
          local version = extract_version(fname, text, version_regex)
            or ("msg-" .. tostring(msg_id))
          candidates[#candidates + 1] = {
            version = version,
            url = ext_url,
            filename = fname,
            post_url = post_url,
            message_id = msg_id,
            source = "telegram",
            telegram_mode = active_mode,
            telegram_track_only = false,
            download_available = true,
            timestamp = msg.timestamp,
            changelog = text ~= "" and text or nil,
          }
        end
      end
    end
  end

  return {
    channel_key = channel_key,
    channel_display = channel_display,
    active_mode = active_mode,
    candidates = candidates,
  }
end

function telegram_channel.channel_candidates(spec)
  if type(spec) ~= "table" then
    error("telegram_channel.channel_candidates expects a table")
  end
  local raw = resolve_fetch_messages()({
    channel = require_string(spec, "channel"),
    mode = optional_string(spec, "mode"),
    web_base_url = optional_string(spec, "web_base_url"),
  })
  return telegram_channel.candidates_from_messages(raw.messages or {}, {
    channel_key = raw.channel_key,
    channel_display = raw.channel_display,
    active_mode = raw.active_mode,
    file_regex = optional_string(spec, "file_regex"),
    version_regex = optional_string(spec, "version_regex"),
  })
end

function telegram_channel.package(spec)
  if type(spec) ~= "table" then
    error("telegram_channel.package expects a table")
  end
  local result = telegram_channel.channel_candidates(spec)
  local candidates = result.candidates or {}
  if spec.install ~= nil then
    for _, candidate in ipairs(candidates) do
      candidate.install = spec.install
    end
  end
  local pkg = {
    name = spec.name or result.channel_display or "telegram-channel",
    source_priority = { "telegram" },
    updates = candidates,
    builtin_version = spec.builtin_version,
  }
  return package_version(pkg)
end

return telegram_channel
