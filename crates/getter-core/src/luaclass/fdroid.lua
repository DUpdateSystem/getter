-- F-Droid v2 index-v2.json parser and version/ABI selector using lazy JsonView.
-- Signature verification (entry.jar / index.jar) stays in Rust.

local fdroid = {}

fdroid.PROVIDER_ID = "fdroid"

local function trim(s)
  if type(s) ~= "string" then
    return nil
  end
  local trimmed = s:match("^%s*(.-)%s*$")
  if trimmed == "" then
    return nil
  end
  return trimmed
end

local function is_container(v)
  local t = type(v)
  return t == "table" or t == "userdata"
end

local function iter_pairs(v)
  if type(v) == "userdata" then
    return v:pairs()
  elseif type(v) == "table" then
    return pairs(v)
  end
  return function()
    return nil, nil
  end
end

local function iter_ipairs(v)
  if type(v) == "userdata" then
    return v:ipairs()
  elseif type(v) == "table" then
    return ipairs(v)
  end
  return function()
    return nil, nil
  end
end

-- Picks a display string from an F-Droid v2 localized map (en-US first,
-- then lexicographically first "en*" locale, then lexicographically first entry)
-- or a plain string — matching Rust's serde_json::Map (BTreeMap) order.
function fdroid.v2_localized(val)
  if val == nil then
    return nil
  end
  if type(val) == "string" then
    if trim(val) ~= nil then
      return val
    end
    return nil
  end
  if not is_container(val) then
    return nil
  end
  local en_us = val["en-US"]
  if type(en_us) == "string" then
    return trim(en_us)
  end
  local best_en_key = nil
  local best_en_val = nil
  local best_any_key = nil
  local best_any_val = nil
  for k, v in iter_pairs(val) do
    if type(k) == "string" then
      if k:sub(1, 2) == "en" then
        if best_en_key == nil or k < best_en_key then
          best_en_key = k
          best_en_val = v
        end
      end
      if best_any_key == nil or k < best_any_key then
        best_any_key = k
        best_any_val = v
      end
    end
  end
  local chosen = best_en_key ~= nil and best_en_val or best_any_val
  if type(chosen) == "string" then
    return trim(chosen)
  end
  return nil
end

function fdroid.artifact_url(base, apk_name)
  if type(base) ~= "string" then
    return apk_name
  end
  local clean_base = base:gsub("/+$", "")
  return clean_base .. "/" .. apk_name
end

local function parse_endpoint(index_view)
  local repo = index_view.repo
  if not is_container(repo) then
    error("failed to parse F-Droid catalog JSON: missing field 'repo'")
  end
  local ts = repo.timestamp
  local ts_str = nil
  if type(ts) == "number" then
    ts_str = string.format("%.0f", ts)
  elseif type(ts) == "string" then
    ts_str = ts
  end
  local out = {}
  local name = fdroid.v2_localized(repo.name)
  if name ~= nil then
    out.name = name
  end
  if type(repo.address) == "string" then
    out.url = repo.address
  end
  if ts_str ~= nil then
    out.timestamp = ts_str
  end
  return out
end

-- Returns (compatible: boolean, rank: number) where lower rank is better.
-- When preferred_abis is nil or empty, all releases are compatible with rank 0.
local function abi_match_rank(nativecode, preferred_abis)
  if preferred_abis == nil or #preferred_abis == 0 then
    return true, 0
  end
  local abis = {}
  if is_container(nativecode) then
    for _, abi in iter_ipairs(nativecode) do
      if type(abi) == "string" and abi ~= "" then
        abis[#abis + 1] = abi
      end
    end
  end
  -- Universal APK (no nativecode restriction): compatible with any device,
  -- ranked right after exact ABI matches.
  if #abis == 0 then
    return true, #preferred_abis + 1
  end
  local best_rank = nil
  for idx, pref in ipairs(preferred_abis) do
    for _, abi in ipairs(abis) do
      if abi == pref then
        if best_rank == nil or idx < best_rank then
          best_rank = idx
        end
      end
    end
  end
  if best_rank ~= nil then
    return true, best_rank
  end
  return false, 0
end

local function parse_versions(package_name, versions_view, preferred_abis)
  local entries = {}
  if is_container(versions_view) then
    for ver_key, ver in iter_pairs(versions_view) do
      if is_container(ver) then
        local manifest = ver.manifest
        local file = ver.file
        if not is_container(manifest) then
          error("F-Droid catalog is missing required field manifest for " .. package_name)
        end
        if not is_container(file) then
          error("F-Droid catalog is missing required field file for " .. package_name)
        end
        local version_name = manifest.versionName
        if type(version_name) ~= "string" then
          error("F-Droid catalog is missing required field versionName for " .. package_name)
        end
        local raw_file_name = file.name
        if type(raw_file_name) ~= "string" then
          error("F-Droid catalog is missing required field file.name for " .. package_name)
        end
        local apk_name = raw_file_name:gsub("^/+", "")
        if apk_name == "" then
          error("F-Droid catalog is missing required field file.name for " .. package_name)
        end
        local ok_abi, abi_rank = abi_match_rank(manifest.nativecode, preferred_abis)
        if ok_abi then
          local rel = {
            version = version_name,
            apk_name = apk_name,
            _ver_key = tostring(ver_key),
            _abi_rank = abi_rank,
          }
          if type(manifest.versionCode) == "number" then
            rel.version_code = manifest.versionCode
          end
          if type(file.sha256) == "string" and file.sha256 ~= "" then
            rel.sha256 = file.sha256
          end
          if type(file.size) == "number" then
            rel.size = file.size
          end
          entries[#entries + 1] = rel
        end
      end
    end
  end

  -- Sort newest-first by version_code (nil last), then best ABI rank,
  -- then deterministic version-key order matching Rust's BTreeMap + stable sort.
  table.sort(entries, function(a, b)
    local ac = a.version_code
    local bc = b.version_code
    if ac ~= bc then
      if ac == nil then
        return false
      end
      if bc == nil then
        return true
      end
      return ac > bc
    end
    if a._abi_rank ~= b._abi_rank then
      return a._abi_rank < b._abi_rank
    end
    return a._ver_key < b._ver_key
  end)

  for i = 1, #entries do
    entries[i]._ver_key = nil
    entries[i]._abi_rank = nil
  end
  return entries
end

local function build_candidates(releases, endpoint_url)
  local out = {}
  for _, rel in ipairs(releases) do
    local url = endpoint_url ~= nil and fdroid.artifact_url(endpoint_url, rel.apk_name)
      or rel.apk_name
    local artifact = {
      name = rel.apk_name,
      url = url,
      file_name = rel.apk_name,
      manual_only = false,
    }
    if rel.sha256 ~= nil then
      artifact.sha256 = rel.sha256
    end
    if rel.size ~= nil then
      artifact.size = rel.size
    end
    local cand = {
      version = rel.version,
      source = fdroid.PROVIDER_ID,
      artifacts = { artifact },
      depends = {},
    }
    if rel.version_code ~= nil then
      cand.version_code = rel.version_code
    end
    out[#out + 1] = cand
  end
  return out
end

-- O(1) lazy single-package lookup & candidate builder on a JsonView (or table).
function fdroid.update_candidates_from_v2(index_view, package_name, endpoint_url, options)
  if not is_container(index_view) then
    error("fdroid.update_candidates_from_v2 expects a JsonView or table")
  end
  local endpoint = parse_endpoint(index_view)
  local packages = index_view.packages
  local pkg = is_container(packages) and packages[package_name] or nil
  if not is_container(pkg) then
    return {
      found = false,
      endpoint = endpoint,
      candidates = {},
    }
  end
  local preferred_abis = type(options) == "table" and options.preferred_abis or nil
  local releases = parse_versions(package_name, pkg.versions, preferred_abis)
  local effective_url = endpoint_url or endpoint.url
  local meta = is_container(pkg.metadata) and pkg.metadata or nil
  local app = {
    package_name = package_name,
    packages = releases,
  }
  if meta ~= nil then
    local name = fdroid.v2_localized(meta.name)
    if name ~= nil then
      app.name = name
    end
    local summary = fdroid.v2_localized(meta.summary)
    if summary ~= nil then
      app.summary = summary
    end
  end
  return {
    found = true,
    endpoint = endpoint,
    app = app,
    candidates = build_candidates(releases, effective_url),
  }
end

-- Full catalog parser for catalog/autogen/search callers.
function fdroid.parse_v2_catalog(index_view)
  if not is_container(index_view) then
    error("fdroid.parse_v2_catalog expects a JsonView or table")
  end
  local endpoint = parse_endpoint(index_view)
  local apps = {}
  local packages = index_view.packages
  if is_container(packages) then
    local pkg_names = {}
    for pkg_name, _ in iter_pairs(packages) do
      if type(pkg_name) ~= "string" or trim(pkg_name) == nil then
        error("F-Droid catalog is missing required field id for packages")
      end
      pkg_names[#pkg_names + 1] = pkg_name
    end
    table.sort(pkg_names)
    for _, pkg_name in ipairs(pkg_names) do
      local pkg = packages[pkg_name]
      if is_container(pkg) then
        local releases = parse_versions(pkg_name, pkg.versions, nil)
        local meta = is_container(pkg.metadata) and pkg.metadata or nil
        local app = {
          package_name = pkg_name,
          packages = releases,
        }
        if meta ~= nil then
          local name = fdroid.v2_localized(meta.name)
          if name ~= nil then
            app.name = name
          end
          local summary = fdroid.v2_localized(meta.summary)
          if summary ~= nil then
            app.summary = summary
          end
        end
        apps[#apps + 1] = app
      end
    end
  end
  return {
    endpoint = endpoint,
    apps = apps,
  }
end

-- O(1) lazy single-package lookup & candidate builder on an XmlView (F-Droid v1 index.xml).
-- Preserves exact parity with Rust parse_fdroid_index_xml / parse_fdroid_app / parse_fdroid_release.
function fdroid.update_candidates_from_v1(xml_view, package_name, endpoint_url)
  if type(xml_view) ~= "userdata" then
    error("fdroid.update_candidates_from_v1 expects an XmlView")
  end
  local repo = xml_view:child("repo")
  local endpoint = {}
  if repo ~= nil then
    local name = repo:attr("name")
    if type(name) == "string" then
      endpoint.name = name
    end
    local url = repo:attr("url")
    if type(url) == "string" then
      endpoint.url = url
    end
    local ts = repo:attr("timestamp")
    if type(ts) == "string" then
      endpoint.timestamp = ts
    end
  end

  local app_node = xml_view:find_by_attr("application", "id", package_name)
  if app_node == nil then
    -- Fallback for XML where id is a child element instead of an attribute.
    local apps = xml_view:children("application")
    for i = 1, #apps do
      local node = apps[i]
      if node:attr("id") == nil and node:child_text("id") == package_name then
        app_node = node
        break
      end
    end
  end

  if app_node == nil then
    return {
      found = false,
      endpoint = endpoint,
      candidates = {},
    }
  end

  local releases = {}
  local pkg_nodes = app_node:children("package")
  for i = 1, #pkg_nodes do
    local pkg = pkg_nodes[i]
    local version = pkg:child_text("version")
    if version == nil then
      error("F-Droid catalog is missing required field version for " .. package_name)
    end
    local apk_name = pkg:child_text("apkname")
    if apk_name == nil then
      error("F-Droid catalog is missing required field apkname for " .. package_name)
    end
    local rel = {
      version = version,
      apk_name = apk_name,
    }
    local vc_str = pkg:child_text("versioncode")
    if vc_str ~= nil then
      local vc = tonumber(vc_str)
      if vc == nil or vc ~= math.floor(vc) then
        error("F-Droid catalog field versioncode for " .. package_name .. " is invalid: " .. vc_str)
      end
      rel.version_code = vc
    end
    local size_str = pkg:child_text("size")
    if size_str ~= nil then
      local sz = tonumber(size_str)
      if sz == nil or sz < 0 or sz ~= math.floor(sz) then
        error("F-Droid catalog field size for " .. package_name .. " is invalid: " .. size_str)
      end
      rel.size = sz
    end
    local hashes = pkg:children("hash")
    for j = 1, #hashes do
      local h = hashes[j]
      if h:attr("type") == "sha256" then
        local txt = trim(h.text)
        if txt ~= nil then
          rel.sha256 = txt
          break
        end
      end
    end
    releases[#releases + 1] = rel
  end

  local app = {
    package_name = package_name,
    packages = releases,
  }
  local app_name = app_node:child_text("name")
  if app_name ~= nil then
    app.name = app_name
  end
  local app_summary = app_node:child_text("summary")
  if app_summary ~= nil then
    app.summary = app_summary
  end
  local effective_url = endpoint_url or endpoint.url
  return {
    found = true,
    endpoint = endpoint,
    app = app,
    candidates = build_candidates(releases, effective_url),
  }
end

return fdroid
