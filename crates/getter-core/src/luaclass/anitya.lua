-- Anitya (release-monitoring.org) Lua provider.
-- Supports querying by numeric project_id (/api/v2/versions/?project_id=...)
-- or by package name + ecosystem (/api/v2/packages/?name=...&ecosystem=...).

local common = require("luaclass.registry_common")

local M = {}

function M.parse_response(data, opts)
  opts = opts or {}
  local include_pre = opts.include_prereleases == true or opts.use_pre_release == true
  local entries = {}

  if type(data) ~= "table" then
    return {}
  end

  -- /api/v2/versions/ shape: { stable_versions = [...], versions = [...], latest_version = "..." }
  local list = nil
  if not include_pre and type(data.stable_versions) == "table" and #data.stable_versions > 0 then
    list = data.stable_versions
  elseif type(data.versions) == "table" and #data.versions > 0 then
    list = data.versions
  end

  if list ~= nil then
    for _, v in ipairs(list) do
      if type(v) == "string" and v ~= "" then
        entries[#entries + 1] = { version = v }
      end
    end
  elseif type(data.items) == "table" then
    -- /api/v2/packages/ shape: { items = [ { stable_version = "...", version = "..." } ] }
    for _, item in ipairs(data.items) do
      if type(item) == "table" then
        local v = (not include_pre and common.non_empty(item.stable_version)) or common.non_empty(item.version)
        if v ~= nil then
          entries[#entries + 1] = { version = v }
        end
      end
    end
  elseif common.non_empty(data.latest_version) ~= nil then
    entries[#entries + 1] = { version = data.latest_version }
  end

  return common.filter_and_sort(entries, opts)
end

function M.package_version(opts)
  if type(opts) ~= "table" then
    error("anitya expects a table")
  end
  local base_url = common.trim_trailing_slash(common.non_empty(opts.base_url) or "https://release-monitoring.org")
  local url
  local cache_key
  local label
  if opts.project_id ~= nil then
    local pid = tostring(opts.project_id)
    url = base_url .. "/api/v2/versions/?project_id=" .. common.url_encode(pid)
    cache_key = "anitya:project:" .. pid
    label = "anitya:" .. pid
  else
    local name = common.require_string(opts, "name", "anitya")
    local eco = common.non_empty(opts.ecosystem)
    url = base_url .. "/api/v2/packages/?name=" .. common.url_encode(name)
    cache_key = "anitya:pkg:" .. name
    if eco ~= nil then
      url = url .. "&ecosystem=" .. common.url_encode(eco)
      cache_key = cache_key .. ":" .. eco
    end
    label = name
  end

  local data
  if type(opts.json) == "string" then
    data = getter.json.decode(opts.json)
  else
    data = common.fetch_json({
      provider = "anitya",
      permission_id = opts.permission_id or "anitya",
      cache_key = cache_key,
      url = url,
      headers = { Accept = "application/json" },
    }).value
  end

  local candidates = M.parse_response(data, opts)
  return common.build_package("anitya", opts.display_name or label, opts, function()
    return candidates
  end)
end

return M
