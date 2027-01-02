-- Generic conditional-HTTP + persistent cache helper for Lua sources.
--
-- Calls the host-provided generic interfaces:
--   - getter.http.get(request)
--   - getter.cache.mode(), getter.cache.get(key), getter.cache.put(entry), getter.cache.touch(key, freshness)
--   - getter.json.decode(str)
--
-- Any Lua source (GitHub, GitLab, Codeberg, F-Droid, custom sites, etc.) can
-- require("luaclass.http_cache") to get ETag / If-None-Match / If-Modified-Since
-- 304 Not Modified revalidation, stale-cache fallback, and custom error fallback.

local http_cache = {}

local function shallow_copy(tbl)
  local out = {}
  if type(tbl) == "table" then
    for k, v in pairs(tbl) do
      out[k] = v
    end
  end
  return out
end

local function has_header_ci(headers, target_lower)
  for k, _ in pairs(headers) do
    if type(k) == "string" and string.lower(k) == target_lower then
      return true
    end
  end
  return false
end

local function non_empty_string(v)
  if type(v) == "string" and v ~= "" then
    return v
  end
  return nil
end

local function require_generic_host()
  if type(getter) ~= "table"
      or type(getter.http) ~= "table"
      or type(getter.http.get) ~= "function" then
    error("luaclass.http_cache requires operation-installed getter.http.get")
  end
  if type(getter.cache) ~= "table"
      or type(getter.cache.mode) ~= "function"
      or type(getter.cache.get) ~= "function"
      or type(getter.cache.put) ~= "function"
      or type(getter.cache.touch) ~= "function" then
    error("luaclass.http_cache requires operation-installed getter.cache")
  end
end

local function merge_freshness(prev, headers)
  local freshness = {}
  if type(prev) == "table" then
    if non_empty_string(prev.etag) then
      freshness.etag = prev.etag
    end
    if non_empty_string(prev.last_modified) then
      freshness.last_modified = prev.last_modified
    end
  end
  if type(headers) == "table" then
    if non_empty_string(headers["etag"]) then
      freshness.etag = headers["etag"]
    end
    if non_empty_string(headers["last-modified"]) then
      freshness.last_modified = headers["last-modified"]
    end
  end
  return freshness
end

local function build_stale_diagnostics(cache_key, provider, err_msg, fetched_at_unix, extra_diags)
  local diags = {
    {
      code = "cache.refresh_failed",
      message = err_msg,
      cache_key = cache_key,
      provider = provider,
      stale_fetched_at_unix = fetched_at_unix,
    },
    {
      code = "used_stale_cache",
      message = "using stale provider cache after refresh failure",
      cache_key = cache_key,
      provider = provider,
      stale_fetched_at_unix = fetched_at_unix,
    },
  }
  if type(extra_diags) == "table" then
    for _, d in ipairs(extra_diags) do
      diags[#diags + 1] = d
    end
  end
  return diags
end

function http_cache.fetch(opts)
  if type(opts) ~= "table" then
    error("http_cache.fetch expects an options table")
  end
  require_generic_host()

  local cache_key = opts.cache_key
  local provider = opts.provider
  local url = opts.url
  if not non_empty_string(cache_key) then
    error("http_cache.fetch requires non-empty string 'cache_key'")
  end
  if not non_empty_string(provider) then
    error("http_cache.fetch requires non-empty string 'provider'")
  end
  if not non_empty_string(url) then
    error("http_cache.fetch requires non-empty string 'url'")
  end

  local mode = getter.cache.mode()
  if opts.check_permission == true and type(getter.http.check_permission) == "function" then
    local check = getter.http.check_permission
    if type(getter_builtin) == "table"
        and type(getter_builtin.http) == "table"
        and type(getter_builtin.http.check_permission) == "function" then
      check = getter_builtin.http.check_permission
    end
    check({ url = url, permission_id = opts.permission_id })
  end
  local cached = getter.cache.get(cache_key)

  if mode == "cache_only" then
    if cached ~= nil then
      return {
        value = cached.value,
        source = "cache",
        revalidated = false,
        cache_key = cache_key,
        diagnostics = {},
      }
    end
    error("provider cache-only miss for '" .. cache_key .. "' (" .. provider .. ")")
  end

  if mode == "use_cached" and cached ~= nil then
    return {
      value = cached.value,
      source = "cache",
      revalidated = false,
      cache_key = cache_key,
      diagnostics = {},
    }
  end

  local headers = shallow_copy(opts.headers)
  if cached ~= nil and type(cached.freshness) == "table" then
    local etag = non_empty_string(cached.freshness.etag)
    if etag ~= nil and not has_header_ci(headers, "if-none-match") then
      headers["If-None-Match"] = etag
    end
    local last_modified = non_empty_string(cached.freshness.last_modified)
    if last_modified ~= nil and not has_header_ci(headers, "if-modified-since") then
      headers["If-Modified-Since"] = last_modified
    end
  end

  local req = {
    url = url,
    method = opts.method,
    body = opts.body,
    decompress = opts.decompress,
    select_kind = opts.select_kind,
    select_package = opts.select_package,
    headers = headers,
    auth_secret = opts.auth_secret,
    permission_id = opts.permission_id,
    skip_mirror = opts.skip_mirror,
  }

  local http_get_fn = getter.http.get
  if opts.use_builtin_http == true
      and type(getter_builtin) == "table"
      and type(getter_builtin.http) == "table"
      and type(getter_builtin.http.get) == "function" then
    http_get_fn = getter_builtin.http.get
  end
  local ok, res = pcall(http_get_fn, req)
  if ok and type(res) == "table" then
    if res.status == 304 and cached ~= nil then
      local updated_freshness = merge_freshness(cached.freshness, res.headers)
      getter.cache.touch(cache_key, updated_freshness)
      return {
        value = cached.value,
        source = "refreshed",
        revalidated = true,
        cache_key = cache_key,
        diagnostics = {},
      }
    end

    if type(res.status) == "number" and res.status >= 200 and res.status < 300 then
      local parsed = res.body
      local parse_ok = true
      local parse_err = nil
      if type(opts.parse) == "function" then
        parse_ok, parsed = pcall(opts.parse, res.body, res)
        if not parse_ok then
          parse_err = tostring(parsed)
        end
      end
      if parse_ok then
        local freshness = merge_freshness(nil, res.headers)
        getter.cache.put({
          key = cache_key,
          provider = provider,
          value = parsed,
          freshness = freshness,
          raw_body = res.body,
        })
        return {
          value = parsed,
          source = "refreshed",
          revalidated = false,
          cache_key = cache_key,
          diagnostics = {},
        }
      else
        ok = false
        res = "failed to parse HTTP response body: " .. tostring(parse_err)
      end
    end
  end

  local http_res = ok and res or nil
  local err_msg
  if http_res ~= nil then
    err_msg = "HTTP " .. tostring(http_res.status) .. " for " .. url
  else
    err_msg = tostring(res)
  end

  if string.find(err_msg, "package.provider.response_not_in_manifest", 1, true) ~= nil then
    error(err_msg)
  end

  local extra_diags = nil
  if type(opts.on_error) == "function" then
    local fb_ok, fb_res, fb_diags = pcall(opts.on_error, http_res, err_msg, cached)
    if fb_ok then
      if type(fb_diags) == "table" then
        extra_diags = fb_diags
      end
      if type(fb_res) == "table" and fb_res.value ~= nil then
        -- Fallback data comes from a different representation. Never reuse the
        -- primary response's validators, or a later 304 would preserve the
        -- fallback data instead of fetching the primary representation.
        local freshness = fb_res.freshness
        if type(freshness) ~= "table" then
          freshness = {}
        end
        getter.cache.put({
          key = cache_key,
          provider = provider,
          value = fb_res.value,
          freshness = freshness,
          raw_body = fb_res.raw_body,
          extra_raw_bodies = fb_res.extra_raw_bodies,
        })
        return {
          value = fb_res.value,
          source = "refreshed",
          revalidated = false,
          fallback = true,
          cache_key = cache_key,
          diagnostics = fb_res.diagnostics or {},
        }
      end
    end
  end

  if type(opts.report_error) == "function" then
    local remediation = opts.report_error(http_res, err_msg, cached ~= nil)
    if remediation ~= nil then
      if type(extra_diags) ~= "table" or #extra_diags == 0 then
        extra_diags = {
          {
            code = "cache.refresh_failed",
            message = err_msg,
            cache_key = cache_key,
            provider = provider,
          },
        }
      end
      extra_diags[#extra_diags].remediation = remediation
    end
  end

  if cached ~= nil then
    return {
      value = cached.value,
      source = "stale",
      revalidated = false,
      cache_key = cache_key,
      diagnostics = build_stale_diagnostics(
        cache_key,
        provider,
        err_msg,
        cached.fetched_at_unix,
        extra_diags
      ),
    }
  end

  error("provider refresh failed: " .. err_msg)
end

function http_cache.fetch_json(opts)
  if type(opts) ~= "table" then
    error("http_cache.fetch_json expects an options table")
  end
  if type(getter) ~= "table"
      or type(getter.json) ~= "table"
      or type(getter.json.decode) ~= "function" then
    error("luaclass.http_cache.fetch_json requires getter.json.decode")
  end
  local merged = shallow_copy(opts)
  if merged.parse == nil then
    merged.parse = function(body)
      return getter.json.decode(body)
    end
  end
  return http_cache.fetch(merged)
end

return http_cache
