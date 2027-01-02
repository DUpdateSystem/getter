-- Container image (Docker / OCI registry tags) Lua provider.
-- Supports Docker Hub (registry-1.docker.io + auth.docker.io bearer token),
-- GHCR, Quay, and arbitrary OCI Distribution Spec v2 registries.

local common = require("luaclass.registry_common")
local http_cache = require("luaclass.http_cache")

local M = {}

local function normalize_image(opts)
  local image = common.require_string(opts, "image", "container")
  local registry = common.non_empty(opts.registry)
  local repo = image
  if registry == nil then
    local slash = string.find(image, "/", 1, true)
    if slash ~= nil then
      local first = string.sub(image, 1, slash - 1)
      if first == "localhost" or string.find(first, ".", 1, true) ~= nil or string.find(first, ":", 1, true) ~= nil then
        registry = first
        repo = string.sub(image, slash + 1)
      end
    end
  end
  if registry == nil or registry == "docker.io" or registry == "index.docker.io" then
    registry = "registry-1.docker.io"
    if string.find(repo, "/", 1, true) == nil then
      repo = "library/" .. repo
    end
  end
  return registry, repo
end

local function realm_host(realm)
  local authority = string.match(realm, "^https?://([^/?#]+)")
  if authority == nil then
    return nil
  end
  -- Drop userinfo so "https://example.com@127.0.0.1/" is judged by the real host.
  local at = string.match(authority, "^.*@()")
  if at ~= nil then
    authority = string.sub(authority, at)
  end
  local host
  if string.sub(authority, 1, 1) == "[" then
    host = string.match(authority, "^(%[[^%]]+%])")
  else
    host = string.match(authority, "^([^:]+)")
  end
  return host and string.lower(host) or nil
end

local function is_loopback_name(host)
  if host == nil then
    return false
  end
  return host == "localhost" or host == "::1" or host == "[::1]" or string.match(host, "^127%.") ~= nil
end

local function ipv4_octets(host)
  local a, b = string.match(host, "^(%d+)%.(%d+)%.%d+%.%d+$")
  if a == nil then
    return nil
  end
  return tonumber(a), tonumber(b)
end


local function parse_ipv4_part(part)
  if part == nil or part == "" then
    return nil
  end
  if string.match(part, "^0[xX]%x+$") then
    return tonumber(string.sub(part, 3), 16)
  end
  if string.match(part, "^0[0-7]+$") then
    return tonumber(part, 8)
  end
  if string.match(part, "^%d+$") then
    return tonumber(part, 10)
  end
  return nil
end

-- IPv4 as a 32-bit number for dotted, short, decimal, octal, and hex forms.
local function parse_ipv4_numeric(host)
  if string.match(host, "^0[xX]%x+$") then
    local n = tonumber(string.sub(host, 3), 16)
    if n ~= nil and n <= 0xffffffff then
      return n
    end
    return nil
  end
  if string.match(host, "^%d+$") then
    local n = tonumber(host, 10)
    if n ~= nil and n <= 0xffffffff then
      return n
    end
    return nil
  end
  local parts = {}
  for part in string.gmatch(host, "[^.]+") do
    parts[#parts + 1] = part
  end
  if #parts < 2 or #parts > 4 then
    return nil
  end
  if string.find(host, "..", 1, true) or string.sub(host, 1, 1) == "." or string.sub(host, -1) == "." then
    return nil
  end
  local nums = {}
  for i, part in ipairs(parts) do
    local n = parse_ipv4_part(part)
    if n == nil then
      return nil
    end
    nums[i] = n
  end
  if #nums == 2 then
    if nums[1] > 255 or nums[2] > 0xffffff then return nil end
    return nums[1] * 16777216 + nums[2]
  elseif #nums == 3 then
    if nums[1] > 255 or nums[2] > 255 or nums[3] > 0xffff then return nil end
    return nums[1] * 16777216 + nums[2] * 65536 + nums[3]
  end
  if nums[1] > 255 or nums[2] > 255 or nums[3] > 255 or nums[4] > 255 then
    return nil
  end
  return nums[1] * 16777216 + nums[2] * 65536 + nums[3] * 256 + nums[4]
end

local function is_local_or_private_ipv4(n)
  local a = math.floor(n / 16777216) % 256
  local b = math.floor(n / 65536) % 256
  if a == 127 or a == 10 or a == 0 then
    return true
  end
  if a == 172 and b >= 16 and b <= 31 then
    return true
  end
  if a == 192 and b == 168 then
    return true
  end
  if a == 169 and b == 254 then
    return true
  end
  if a == 100 and b >= 64 and b <= 127 then
    return true
  end
  return false
end

local function mapped_ipv4_from_ipv6(host)
  local dotted = string.match(host, "^::ffff:(%d+%.%d+%.%d+%.%d+)$")
  if dotted ~= nil then
    return parse_ipv4_numeric(dotted)
  end
  local hi, lo = string.match(host, "^::ffff:([%x]+):([%x]+)$")
  if hi ~= nil then
    return tonumber(hi, 16) * 65536 + tonumber(lo, 16)
  end
  hi, lo = string.match(host, "^0:0:0:0:0:ffff:([%x]+):([%x]+)$")
  if hi ~= nil then
    return tonumber(hi, 16) * 65536 + tonumber(lo, 16)
  end
  return nil
end

-- Loopback, RFC 1918 private, link-local, unspecified, CGNAT, and IPv6
-- loopback/unique-local/link-local literals, plus localhost names.
local function is_local_or_private_host(host)
  if host == nil then
    return false
  end
  host = string.gsub(host, "^%[", "")
  host = string.gsub(host, "%]$", "")
  host = string.gsub(host, "%%.*$", "")
  while string.sub(host, -1) == "." do
    host = string.sub(host, 1, -2)
  end
  if host == "localhost" or string.match(host, "%.localhost$") ~= nil then
    return true
  end
  local numeric = parse_ipv4_numeric(host)
  if numeric ~= nil then
    return is_local_or_private_ipv4(numeric)
  end
  local a, b = ipv4_octets(host)
  if a ~= nil then
    if a == 127 or a == 10 or a == 0 then
      return true
    end
    if a == 172 and b >= 16 and b <= 31 then
      return true
    end
    if a == 192 and b == 168 then
      return true
    end
    if a == 169 and b == 254 then
      return true
    end
    if a == 100 and b >= 64 and b <= 127 then
      return true
    end
    return false
  end
  if string.find(host, ":", 1, true) ~= nil then
    if host == "::1" or host == "::" then
      return true
    end
    if string.match(host, "^f[cd]") ~= nil or string.match(host, "^fe[89ab]") ~= nil then
      return true
    end
    local mapped = mapped_ipv4_from_ipv6(host)
    if mapped ~= nil then
      return is_local_or_private_ipv4(mapped)
    end
  end
  return false
end

local function resolved_addresses(host)
  if type(getter) ~= "table" or type(getter.http) ~= "table" or type(getter.http.resolve_host) ~= "function" then
    return nil
  end
  local ok, addrs = pcall(getter.http.resolve_host, host)
  if not ok or type(addrs) ~= "table" then
    return nil
  end
  return addrs
end

local function host_is_local_or_private(host)
  if is_local_or_private_host(host) then
    return true
  end
  local addrs = resolved_addresses(host)
  if addrs == nil then
    return false
  end
  for _, addr in ipairs(addrs) do
    if type(addr) == "string" and is_local_or_private_host(addr) then
      return true
    end
  end
  return false
end

local function realm_is_allowed(realm, registry)
  if string.match(realm, "^https?://") == nil then
    return false
  end
  local host = realm_host(realm)
  if host == nil then
    return false
  end
  local registry_host = string.lower(string.match(registry, "^([^/:]+)") or registry)
  if string.sub(registry, 1, 1) == "[" then
    registry_host = string.lower(string.match(registry, "^(%[[^%]]+%])") or registry_host)
  end
  -- A public registry must not be able to point the token request at a
  -- loopback, private, or link-local address, including a hostname that
  -- resolves to one. Local registries may.
  if host_is_local_or_private(host) and not host_is_local_or_private(registry_host) then
    return false
  end
  return true
end

function M.realm_is_allowed(realm, registry)
  return realm_is_allowed(realm, registry)
end

local function parse_www_authenticate(header)
  if type(header) ~= "string" then
    return nil
  end
  local realm = string.match(header, 'realm="([^"]+)"')
  if realm == nil then
    return nil
  end
  local service = string.match(header, 'service="([^"]+)"')
  local scope = string.match(header, 'scope="([^"]+)"')
  return realm, service, scope
end

local function parse_next_link(link_header, scheme_host)
  if type(link_header) ~= "string" then
    return nil
  end
  local target = string.match(link_header, '<([^>]+)>%s*;%s*rel="next"')
  if target == nil then
    target = string.match(link_header, "<([^>]+)>%s*;%s*rel=next")
  end
  if target == nil then
    return nil
  end
  if string.match(target, "^https?://") then
    return target
  end
  if string.sub(target, 1, 1) == "/" then
    return scheme_host .. target
  end
  return scheme_host .. "/" .. target
end

local function fetch_tags_live(registry, repo, opts)
  local scheme = common.non_empty(opts.scheme) or "https"
  local scheme_host = scheme .. "://" .. registry
  local max_pages = tonumber(opts.max_pages) or 5
  local page_size = tonumber(opts.page_size) or 100
  local url = scheme_host .. "/v2/" .. repo .. "/tags/list?n=" .. tostring(page_size)

  local auth_header = nil
  local all_tags = {}
  local page = 0
  local http_get = getter.http.get
  local json_decode = getter.json.decode

  while url ~= nil and page < max_pages do
    page = page + 1
    local headers = { Accept = "application/json" }
    if auth_header ~= nil then
      headers["Authorization"] = auth_header
    end
    local res = http_get({
      url = url,
      headers = headers,
      permission_id = opts.permission_id or "container",
    })
    if res.status == 401 and auth_header == nil then
      local www_auth = res.headers and (res.headers["www-authenticate"] or res.headers["Www-Authenticate"])
      local realm, service, scope = parse_www_authenticate(www_auth)
      if realm ~= nil and realm_is_allowed(realm, registry) then
        local sep = string.find(realm, "?", 1, true) and "&" or "?"
        local token_url = realm
        if service ~= nil then
          token_url = token_url .. sep .. "service=" .. common.url_encode(service)
          sep = "&"
        end
        if scope ~= nil then
          token_url = token_url .. sep .. "scope=" .. common.url_encode(scope)
        end
        local tok_res = http_get({
          url = token_url,
          headers = { Accept = "application/json" },
          permission_id = opts.permission_id or "container",
        })
        if tok_res.status >= 200 and tok_res.status < 300 then
          local tok_data = json_decode(tok_res.body)
          local token = tok_data and (tok_data.token or tok_data.access_token)
          if type(token) == "string" and token ~= "" then
            auth_header = "Bearer " .. token
            headers["Authorization"] = auth_header
            res = http_get({
              url = url,
              headers = headers,
              permission_id = opts.permission_id or "container",
            })
          end
        end
      end
    end
    if res.status < 200 or res.status >= 300 then
      error("container registry HTTP " .. tostring(res.status) .. " for " .. url)
    end
    local data = json_decode(res.body)
    if type(data) == "table" and type(data.tags) == "table" then
      for _, tag in ipairs(data.tags) do
        if type(tag) == "string" and tag ~= "" then
          all_tags[#all_tags + 1] = tag
        end
      end
    end
    local link = res.headers and (res.headers["link"] or res.headers["Link"])
    url = parse_next_link(link, scheme_host)
  end

  return all_tags
end

function M.parse_tags(tags, opts)
  opts = opts or {}
  local entries = {}
  for _, tag in ipairs(tags or {}) do
    if type(tag) == "string" and tag ~= "" and tag ~= "latest" then
      entries[#entries + 1] = { version = tag }
    end
  end
  return common.filter_and_sort(entries, opts)
end

function M.package_version(opts)
  local registry, repo = normalize_image(opts)
  local tags
  if type(opts.tags) == "table" then
    tags = opts.tags
  elseif type(opts.tags_json) == "string" then
    local data = getter.json.decode(opts.tags_json)
    tags = (type(data) == "table" and data.tags) or {}
  else
    local cache_key = "container:" .. registry .. "/" .. repo
    local mode = getter.cache.mode()
    local cached = getter.cache.get(cache_key)
    if mode == "cache_only" or (mode == "use_cached" and cached ~= nil) then
      if cached == nil then
        error("provider cache-only miss for '" .. cache_key .. "' (container)")
      end
      tags = cached.value
    else
      tags = fetch_tags_live(registry, repo, opts)
      getter.cache.put({
        key = cache_key,
        provider = "container",
        value = tags,
        freshness = {},
      })
    end
  end

  local candidates = M.parse_tags(tags, opts)
  return common.build_package("container", opts.display_name or (registry .. "/" .. repo), opts, function()
    return candidates
  end)
end

return M
