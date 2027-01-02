-- Shared helper for language-registry Lua providers.
--
-- Provides version comparison (via getter.version.compare), prerelease
-- classification, regex/prefix filtering, descending version ordering,
-- URL encoding, and package_version assembly over luaclass.http_cache.

local http_cache = require("luaclass.http_cache")

local M = {}

function M.trim(s)
  if type(s) ~= "string" then
    return ""
  end
  return (string.gsub(string.gsub(s, "^%s+", ""), "%s+$", ""))
end

function M.trim_trailing_slash(s)
  return (string.gsub(s, "/+$", ""))
end

function M.non_empty(v)
  if type(v) == "string" then
    local t = M.trim(v)
    if t ~= "" then
      return t
    end
  end
  return nil
end

function M.require_string(tbl, field, provider)
  if type(tbl) ~= "table" then
    error(provider .. " expects a table")
  end
  local v = M.non_empty(tbl[field])
  if v == nil then
    error(provider .. " requires non-empty string field '" .. field .. "'")
  end
  return v
end

function M.url_encode(s)
  return (string.gsub(tostring(s), "([^A-Za-z0-9%-_%.~])", function(c)
    return string.format("%%%02X", string.byte(c))
  end))
end

function M.live_http_available()
  return type(getter) == "table"
    and type(getter.http) == "table"
    and type(getter.http.get) == "function"
    and type(getter.cache) == "table"
    and type(getter.cache.get) == "function"
end

function M.compare_versions(a, b)
  if
    type(getter_builtin) == "table"
    and type(getter_builtin.version) == "table"
    and type(getter_builtin.version.compare) == "function"
  then
    return getter_builtin.version.compare(a, b)
  end
  if
    type(getter) == "table"
    and type(getter.version) == "table"
    and type(getter.version.compare) == "function"
  then
    return getter.version.compare(a, b)
  end
  if a == b then
    return 0
  end
  return a < b and -1 or 1
end

function M.regex_is_match(pattern, text)
  if
    type(getter) == "table"
    and type(getter.regex) == "table"
    and type(getter.regex.is_match) == "function"
  then
    return getter.regex.is_match(pattern, text)
  end
  return string.find(text, pattern) ~= nil
end

-- Detects prerelease / development / snapshot versions across common ecosystems:
-- semver (-alpha, -beta, -rc, -pre, -dev, -next, -canary, -nightly, -snapshot,
-- -preview, -m1, -ea), PEP 440 (1.0a1, 1.0b2, 1.0rc1, 1.0.dev1), RubyGems
-- (1.0.0.pre, 1.0.0.rc1), Maven (.Alpha1, .Beta1, .CR1, -SNAPSHOT), Packagist
-- (dev-main, 1.0.x-dev), CPAN trial (1.23_01), opam (1.0~beta1), LuaRocks
-- (scm-1, dev-1), and Go pseudo-versions (v0.0.0-20230101000000-abcdef123456).
function M.is_prerelease(version)
  if type(version) ~= "string" or version == "" then
    return false
  end
  local lower = string.lower(version)
  -- Strip build metadata (+...) before inspecting prerelease tokens.
  local plus = string.find(lower, "+", 1, true)
  if plus ~= nil then
    lower = string.sub(lower, 1, plus - 1)
  end
  -- Go pseudo-version: -YYYYMMDDHHMMSS-<hex>
  if string.find(lower, "%-%d%d%d%d%d%d%d%d%d%d%d%d%d%d%-[0-9a-f]+") ~= nil then
    return true
  end
  -- Opam tilde prerelease (e.g. 1.0~beta1, 2.0~rc1)
  if string.find(lower, "~", 1, true) ~= nil then
    return true
  end
  -- Packagist dev branches (dev-main, 1.x-dev)
  if string.sub(lower, 1, 4) == "dev-" or string.sub(lower, -4) == "-dev" then
    return true
  end
  -- LuaRocks scm / cvs / git / dev versions
  if
    lower == "scm"
    or string.sub(lower, 1, 4) == "scm-"
    or lower == "dev"
    or string.sub(lower, 1, 4) == "dev-"
    or string.sub(lower, 1, 4) == "cvs-"
    or string.sub(lower, 1, 4) == "git-"
  then
    return true
  end
  -- Explicit prerelease keywords separated by -, ., _, or following a digit
  local keywords = {
    "alpha",
    "beta",
    "preview",
    "canary",
    "nightly",
    "snapshot",
    "unstable",
    "testing",
    "pre",
    "dev",
    "next",
    "rc",
    "cr",
    "ea",
  }
  for _, kw in ipairs(keywords) do
    if
      string.find(lower, "[%-%.%_]" .. kw .. "%d*$", 1) ~= nil
      or string.find(lower, "[%-%.%_]" .. kw .. "[%-%.%_%d]", 1) ~= nil
      or string.find(lower, "%d" .. kw .. "%d*$", 1) ~= nil
      or string.find(lower, "%d" .. kw .. "[%-%.%_%d]", 1) ~= nil
    then
      return true
    end
  end
  -- Semver/Maven milestone: -m1, .m2
  if
    string.find(lower, "[%-%.]m%d+$") ~= nil
    or string.find(lower, "[%-%.]m%d+[%-%.]") ~= nil
  then
    return true
  end
  -- PEP 440 compact alpha/beta: 1.0a1, 1.0b2 (digit + a/b + digit)
  if string.find(lower, "%d[ab]%d") ~= nil then
    return true
  end
  -- CPAN trial/developer underscore before trailing digits: 1.23_01
  if string.find(lower, "%d_%d+$") ~= nil then
    return true
  end
  return false
end

function M.include_prereleases(spec)
  if type(spec) ~= "table" then
    return false
  end
  return spec.include_prereleases == true or spec.use_pre_release == true
end

function M.strip_prefix(version, prefix)
  if type(prefix) == "string" and prefix ~= "" then
    if string.sub(version, 1, #prefix) == prefix then
      return string.sub(version, #prefix + 1)
    end
  end
  return version
end

function M.filter_and_sort(candidates, spec)
  spec = spec or {}
  local allow_pre = M.include_prereleases(spec)
  local include_regex = M.non_empty(spec.include_regex)
  local exclude_regex = M.non_empty(spec.exclude_regex)
  local prefix = M.non_empty(spec.prefix)
  local limit = tonumber(spec.limit) or 20
  if limit < 1 then
    limit = 1
  end

  local seen = {}
  local filtered = {}
  for _, cand in ipairs(candidates) do
    if type(cand) == "table" and M.non_empty(cand.version) ~= nil then
      local raw_ver = M.trim(cand.version)
      local ver = M.strip_prefix(raw_ver, prefix)
      if ver ~= "" then
        local is_pre = cand._prerelease == true or M.is_prerelease(ver)
        local keep = true
        if is_pre and not allow_pre then
          keep = false
        end
        if keep and include_regex ~= nil and not M.regex_is_match(include_regex, ver) then
          keep = false
        end
        if keep and exclude_regex ~= nil and M.regex_is_match(exclude_regex, ver) then
          keep = false
        end
        if keep and not seen[ver] then
          seen[ver] = true
          local entry = {
            version = ver,
            source = cand.source,
            channel = cand.channel or (is_pre and "prerelease" or nil),
            changelog = cand.changelog,
          }
          if type(cand.artifacts) == "table" and #cand.artifacts > 0 then
            entry.artifacts = cand.artifacts
          end
          filtered[#filtered + 1] = entry
        end
      end
    end
  end

  table.sort(filtered, function(a, b)
    local cmp = M.compare_versions(a.version, b.version)
    if cmp ~= 0 then
      return cmp > 0
    end
    return a.version > b.version
  end)

  if #filtered > limit then
    local trimmed = {}
    for i = 1, limit do
      trimmed[i] = filtered[i]
    end
    return trimmed
  end
  return filtered
end

function M.fetch_json(opts)
  local headers = opts.headers or {}
  if headers["User-Agent"] == nil and headers["user-agent"] == nil then
    headers["User-Agent"] = "UpgradeAll-getter"
  end
  return http_cache.fetch_json({
    cache_key = opts.cache_key,
    provider = opts.provider,
    url = opts.url,
    headers = headers,
    auth_secret = opts.auth_secret,
    permission_id = opts.permission_id or opts.provider,
    check_permission = true,
    use_builtin_http = true,
  })
end

function M.fetch_text(opts)
  local headers = opts.headers or {}
  if headers["User-Agent"] == nil and headers["user-agent"] == nil then
    headers["User-Agent"] = "UpgradeAll-getter"
  end
  return http_cache.fetch({
    cache_key = opts.cache_key,
    provider = opts.provider,
    url = opts.url,
    method = opts.method,
    body = opts.body,
    decompress = opts.decompress,
    select_kind = opts.select_kind,
    select_package = opts.select_package,
    headers = headers,
    auth_secret = opts.auth_secret,
    permission_id = opts.permission_id or opts.provider,
    check_permission = true,
    use_builtin_http = true,
  })
end

function M.build_package(provider_id, default_name, spec, candidates_fn)
  if spec ~= nil and type(spec) ~= "table" then
    error(provider_id .. ".package expects a table")
  end
  spec = spec or {}
  local updates = {}
  if M.live_http_available() then
    updates = candidates_fn(spec)
  end
  local pkg = {
    name = M.non_empty(spec.name) or default_name,
    source_priority = { provider_id },
    depends = spec.depends,
  }
  if #updates > 0 then
    pkg.updates = updates
  end
  return package_version(pkg)
end

return M
