-- Official Node.js distribution provider (https://nodejs.org/dist/).
--
-- Reads the public dist index (https://nodejs.org/dist/index.json) and exposes
-- the newest stable release as an update candidate whose single artifact is the
-- archive for the current platform and architecture:
--   linux   x86_64  -> node-vX.Y.Z-linux-x64.tar.xz
--   linux   aarch64 -> node-vX.Y.Z-linux-arm64.tar.xz
--   macos   x86_64  -> node-vX.Y.Z-darwin-x64.tar.gz
--   macos   aarch64 -> node-vX.Y.Z-darwin-arm64.tar.gz
--   windows x86_64  -> node-vX.Y.Z-win-x64.zip
--   windows aarch64 -> node-vX.Y.Z-win-arm64.zip
-- Candidate versions drop the leading "v" so dependency atoms such as
-- ">=generic/nodejs-22.19.0" compare against plain versions.
-- The artifact carries checksum_url = .../vX.Y.Z/SHASUMS256.txt.

local http_cache = require("luaclass.http_cache")

local nodejs_dist = {}

local DEFAULT_DIST_BASE_URL = "https://nodejs.org/dist"
local INDEX_CACHE_KEY = "nodejs-dist-index-v1"

local function trim_trailing_slash(s)
  return (string.gsub(s, "/+$", ""))
end

local function live_http_available()
  return type(getter) == "table"
      and type(getter.http) == "table"
      and type(getter.http.get) == "function"
      and type(getter.cache) == "table"
      and type(getter.cache.get) == "function"
end

-- Returns (file_key, extension) for the current host, or nil when unsupported.
local function host_archive()
  local platform = type(getter) == "table" and getter.platform or nil
  local arch = type(getter) == "table" and getter.arch or nil
  local cpu = nil
  if arch == "x86_64" then
    cpu = "x64"
  elseif arch == "aarch64" then
    cpu = "arm64"
  end
  if cpu == nil then
    return nil
  end
  if platform == "linux" then
    return "linux-" .. cpu, "tar.xz"
  elseif platform == "macos" then
    return "osx-" .. cpu .. "-tar", "tar.gz"
  elseif platform == "windows" then
    return "win-" .. cpu .. "-zip", "zip"
  end
  return nil
end

local function is_stable_version(version)
  return type(version) == "string"
      and string.match(version, "^v%d+%.%d+%.%d+$") ~= nil
end

local function has_file(files, key)
  if type(files) ~= "table" then
    return false
  end
  for _, f in ipairs(files) do
    if f == key then
      return true
    end
  end
  return false
end

function nodejs_dist.candidates(spec)
  spec = spec or {}
  local base = trim_trailing_slash(
    (type(spec.dist_base_url) == "string" and spec.dist_base_url ~= "" and spec.dist_base_url)
      or DEFAULT_DIST_BASE_URL
  )
  local file_key, extension = host_archive()
  if file_key == nil then
    return {}
  end
  local fetched = http_cache.fetch_json({
    cache_key = INDEX_CACHE_KEY .. ":" .. base,
    provider = "nodejs",
    url = base .. "/index.json",
    headers = { ["User-Agent"] = "UpgradeAll-getter" },
    permission_id = "nodejs",
    check_permission = true,
  })
  local index = fetched.value
  local candidates = {}
  if type(index) ~= "table" then
    return candidates
  end
  local limit = tonumber(spec.limit) or 10
  for _, release in ipairs(index) do
    if #candidates >= limit then
      break
    end
    if type(release) == "table"
        and is_stable_version(release.version)
        and has_file(release.files, file_key) then
      local version = string.sub(release.version, 2)
      local file_name = "node-" .. release.version .. "-" .. string.gsub(file_key, "^osx", "darwin")
      file_name = string.gsub(file_name, "%-tar$", "")
      file_name = string.gsub(file_name, "%-zip$", "")
      file_name = file_name .. "." .. extension
      candidates[#candidates + 1] = {
        version = version,
        channel = release.lts and ("lts:" .. tostring(release.lts)) or "stable",
        source = "nodejs",
        artifacts = {
          {
            name = file_name,
            file_name = file_name,
            url = base .. "/" .. release.version .. "/" .. file_name,
            checksum_url = base .. "/" .. release.version .. "/SHASUMS256.txt",
          },
        },
      }
    end
  end
  return candidates
end

-- spec = { name = "Node.js", dist_base_url = nil, limit = 10 }
function nodejs_dist.package(spec)
  if spec ~= nil and type(spec) ~= "table" then
    error("nodejs_dist.package expects a table")
  end
  spec = spec or {}
  local updates = {}
  if live_http_available() then
    updates = nodejs_dist.candidates(spec)
  end
  local package = {
    name = spec.name or "Node.js",
    source_priority = { "nodejs" },
    depends = spec.depends,
  }
  -- An empty Lua table would serialize as an object, not an array.
  if #updates > 0 then
    package.updates = updates
  end
  return package_version(package)
end

return nodejs_dist
