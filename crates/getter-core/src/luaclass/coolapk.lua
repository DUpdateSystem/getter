-- CoolApk (酷安) detail & history JSON parser and update-candidate builder.
-- Token signing (X-App-Token) and guest device-id transport remain in Rust.

local coolapk = {}

coolapk.PROVIDER_ID = "coolapk"
coolapk.LEGACY_HUB_UUID = "1c010cc9-cff8-4461-8993-a86cd190d377"
coolapk.API_BASE = "https://api2.coolapk.com"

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

local function is_http_url(value)
  if type(value) ~= "string" then
    return false
  end
  local lower = value:lower()
  local rest = lower:match("^https://(.+)$") or lower:match("^http://(.+)$")
  if not rest then
    return false
  end
  if rest:find("%s") then
    return false
  end
  local host = rest:match("^([^/?#]+)")
  return host ~= nil and host ~= ""
end

local function to_id_string(val)
  if type(val) == "string" then
    return val
  elseif type(val) == "number" then
    if val == math.floor(val) then
      return string.format("%.0f", val)
    end
    return tostring(val)
  end
  return nil
end

local function parse_apk_length(val)
  local n = nil
  if type(val) == "number" then
    if val >= 0 and val == math.floor(val) then
      n = val
    end
  elseif type(val) == "string" then
    local trimmed = val:match("^%s*(.-)%s*$")
    if trimmed:match("^%d+$") then
      n = tonumber(trimmed)
    end
  end
  if n ~= nil and n > 0 then
    return n
  end
  return nil
end

function coolapk.parse_detail(package_name, raw_json)
  if type(raw_json) ~= "string" then
    error("failed to parse CoolApk JSON: expected string")
  end
  local ok, envelope = pcall(getter.json.decode, raw_json)
  if not ok then
    error("failed to parse CoolApk JSON: " .. tostring(envelope))
  end
  if type(envelope) ~= "table" then
    error("failed to parse CoolApk JSON: expected object")
  end
  if envelope.status == -2 then
    return nil
  end
  local data = envelope.data
  if type(data) ~= "table" then
    error("CoolApk detail is missing data")
  end
  local version_name = data.apkversionname
  if type(version_name) ~= "string" or trim(version_name) == nil then
    error("CoolApk detail is missing apkversionname")
  end
  local aid = to_id_string(data.id)
  if aid == nil then
    error("CoolApk detail is missing id")
  end

  local download_url = nil
  if type(data.apkfile) == "string" then
    local candidate = data.apkfile:match("^%s*(.-)%s*$")
    if is_http_url(candidate) then
      download_url = candidate
    end
  end
  if download_url == nil then
    download_url = coolapk.API_BASE .. "/v6/apk/download?pn=" .. package_name .. "&aid=" .. aid
  end

  local release = {
    version_name = version_name,
    download_url = download_url,
    aid = aid,
  }
  if type(data.apkversioncode) == "number" then
    release.version_code = data.apkversioncode
  end
  if type(data.changelog) == "string" then
    release.changelog = data.changelog
  end
  local size = parse_apk_length(data.apklength)
  if size ~= nil then
    release.size = size
  end
  return release
end

function coolapk.parse_history(package_name, aid, raw_json)
  if type(raw_json) ~= "string" then
    error("failed to parse CoolApk JSON: expected string")
  end
  local ok, envelope = pcall(getter.json.decode, raw_json)
  if not ok then
    error("failed to parse CoolApk JSON: " .. tostring(envelope))
  end
  if type(envelope) ~= "table" then
    error("failed to parse CoolApk JSON: expected object")
  end
  local items = envelope.data
  if type(items) ~= "table" then
    return {}
  end
  local out = {}
  for _, item in ipairs(items) do
    if type(item) == "table" then
      local version_name = item.versionName
      if type(version_name) == "string" and trim(version_name) ~= nil then
        local vid = to_id_string(item.versionId)
        if vid ~= nil then
          vid = trim(vid)
        end
        if vid ~= nil then
          local rel = {
            version_name = version_name,
            download_url = coolapk.API_BASE
              .. "/v6/apk/downloadHistory?pn="
              .. package_name
              .. "&aid="
              .. aid
              .. "&versionId="
              .. vid
              .. "&downloadFrom=coolapk",
            aid = aid,
          }
          if type(item.versionCode) == "number" then
            rel.version_code = item.versionCode
          end
          out[#out + 1] = rel
        end
      end
    end
  end
  return out
end

function coolapk.update_candidates(releases)
  local out = {}
  for _, rel in ipairs(releases or {}) do
    local apk_name = rel.version_name .. ".apk"
    local artifact = {
      name = apk_name,
      url = rel.download_url,
      content_type = "application/vnd.android.package-archive",
      file_name = apk_name,
      manual_only = false,
    }
    if rel.size ~= nil then
      artifact.size = rel.size
    end
    local cand = {
      version = rel.version_name,
      source = coolapk.PROVIDER_ID,
      artifacts = { artifact },
      depends = {},
    }
    if rel.version_code ~= nil then
      cand.version_code = rel.version_code
    end
    if rel.changelog ~= nil then
      cand.changelog = rel.changelog
    end
    out[#out + 1] = cand
  end
  return out
end

function coolapk.detail_envelope(package_name, detail_json, history_json)
  local latest = coolapk.parse_detail(package_name, detail_json)
  if latest == nil then
    return {
      operation = "coolapk.detail",
      provider = coolapk.PROVIDER_ID,
      legacy_hub_uuid = coolapk.LEGACY_HUB_UUID,
      package_name = package_name,
      available = false,
      candidates = {},
    }
  end
  local releases = { latest }
  if type(history_json) == "string" then
    local history = coolapk.parse_history(package_name, latest.aid, history_json)
    for _, rel in ipairs(history) do
      releases[#releases + 1] = rel
    end
  end
  return {
    operation = "coolapk.detail",
    provider = coolapk.PROVIDER_ID,
    legacy_hub_uuid = coolapk.LEGACY_HUB_UUID,
    package_name = package_name,
    available = true,
    candidates = coolapk.update_candidates(releases),
  }
end

return coolapk
