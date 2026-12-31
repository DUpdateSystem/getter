-- Two-layer Telegram Channel software source provider.
--
-- Layer 1 (anonymous): scrapes public https://t.me/s/<channel> without login.
-- Layer 2 (mtproto, recommended): uses pure-Rust grammers-client MTProto with
-- user-provided api_id/api_hash for full public + joined private channels and
-- 2-4 GB chunked resumable downloads.

local telegram_channel = {}

local function require_string(tbl, field)
  local value = tbl[field]
  if type(value) ~= "string" or value == "" then
    error("telegram_channel requires non-empty string field '" .. field .. "'")
  end
  return value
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

local function resolve_telegram_provider()
  if
    type(getter_builtin) == "table"
    and type(getter_builtin.provider) == "table"
    and type(getter_builtin.provider.telegram) == "table"
    and type(getter_builtin.provider.telegram.channel_candidates) == "function"
  then
    return getter_builtin.provider.telegram.channel_candidates
  end
  if
    type(getter) == "table"
    and type(getter.provider) == "table"
    and type(getter.provider.telegram) == "table"
    and type(getter.provider.telegram.channel_candidates) == "function"
  then
    return getter.provider.telegram.channel_candidates
  end
  error("luaclass.telegram_channel requires operation-installed getter_builtin.provider.telegram.channel_candidates")
end

function telegram_channel.channel_candidates(spec)
  if type(spec) ~= "table" then
    error("telegram_channel.channel_candidates expects a table")
  end
  local host_spec = {
    channel = require_string(spec, "channel"),
    mode = optional_string(spec, "mode"),
    file_regex = optional_string(spec, "file_regex"),
    version_regex = optional_string(spec, "version_regex"),
    name = optional_string(spec, "name"),
    web_base_url = optional_string(spec, "web_base_url"),
  }
  return resolve_telegram_provider()(host_spec)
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
  }
  return package_version(pkg)
end

return telegram_channel
