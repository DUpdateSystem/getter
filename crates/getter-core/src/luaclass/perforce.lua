#!/bin/upa-lua v1
-- Built-in Perforce (Helix Core / Swarm) update source module.
--
-- The Rust host provides only the raw transport primitive
-- (`getter_builtin.provider.perforce.query`, backed by p4 CLI or Swarm v11 HTTP).
-- Deleted-action filtering, version formatting, filename defaults,
-- `getter-p4://depot?...` URL construction, and update candidate assembly live
-- here in Lua.

local perforce = {}

local function trim(s)
  return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

local function optional_string(spec, field)
  local value = spec[field]
  if value == nil then
    return nil
  end
  if type(value) ~= "string" then
    error("perforce field '" .. field .. "' must be a string")
  end
  return value
end

local function optional_number(spec, field)
  local value = spec[field]
  if value == nil then
    return nil
  end
  if type(value) ~= "number" then
    error("perforce field '" .. field .. "' must be a number")
  end
  return value
end

local function resolve_perforce_query()
  if type(getter_builtin) == "table"
      and type(getter_builtin.provider) == "table"
      and type(getter_builtin.provider.perforce) == "table"
      and type(getter_builtin.provider.perforce.query) == "function" then
    return getter_builtin.provider.perforce.query
  end
  if type(getter) == "table"
      and type(getter.provider) == "table"
      and type(getter.provider.perforce) == "table"
      and type(getter.provider.perforce.query) == "function" then
    return getter.provider.perforce.query
  end
  error("luaclass.perforce requires operation-installed getter_builtin.provider.perforce.query")
end

local function extract_str(rec, keys)
  if type(rec) ~= "table" then
    return nil
  end
  for _, k in ipairs(keys) do
    local v = rec[k]
    if type(v) == "string" then
      local t = trim(v)
      if t ~= "" then
        return t
      end
    end
  end
  return nil
end

local function extract_uint(rec, keys)
  if type(rec) ~= "table" then
    return nil
  end
  for _, k in ipairs(keys) do
    local v = rec[k]
    if type(v) == "number" and v >= 0 and math.floor(v) == v then
      return v
    end
    if type(v) == "string" then
      local n = tonumber(trim(v))
      if n ~= nil and n >= 0 and math.floor(n) == n then
        return n
      end
    end
  end
  return nil
end

local function is_deleted_action(action)
  if type(action) ~= "string" then
    return false
  end
  local lower = string.lower(trim(action))
  return lower == "delete" or lower == "move/delete" or lower == "purge"
end

local function percent_encode(input)
  return (string.gsub(input, "([^A-Za-z0-9%-%_%.%~])", function(c)
    return string.format("%%%02X", string.byte(c))
  end))
end

local function default_file_name_for_path(depot_path, revision_pin, archive_zip)
  local trimmed = depot_path
  trimmed = string.gsub(trimmed, "/%.%.%.$", "")
  trimmed = string.gsub(trimmed, "%.%.%.$", "")
  trimmed = string.gsub(trimmed, "/+$", "")
  local base = string.match(trimmed, "([^/]+)$")
  if base == nil or base == "" then
    base = "perforce-artifact"
  end
  if archive_zip == true then
    local stripped = string.gsub(revision_pin, "^[@#]+", "")
    local safe_pin = string.gsub(stripped, "[^A-Za-z0-9%.%-%_]", "_")
    return base .. "-" .. safe_pin .. ".zip"
  end
  return base
end

local function build_perforce_download_url(source_id, depot_path, revision_pin, archive_zip, transport, file_name)
  local url = "getter-p4://depot?source_id="
      .. percent_encode(source_id)
      .. "&path="
      .. percent_encode(depot_path)
      .. "&rev="
      .. percent_encode(revision_pin)
  if archive_zip == true then
    url = url .. "&archive=zip"
  end
  if type(transport) == "string" and transport ~= "" and transport ~= "auto" then
    url = url .. "&transport=" .. transport
  end
  if type(file_name) == "string" then
    local t = trim(file_name)
    if t ~= "" then
      url = url .. "&file_name=" .. percent_encode(t)
    end
  end
  return url
end

local function make_candidate_row(version, changelog, file_name, download_url, size)
  local artifact = {
    name = file_name,
    file_name = file_name,
    url = download_url,
  }
  if size ~= nil then
    artifact.size = size
  end
  local row = {
    version = version,
    source = "perforce",
    artifacts = { artifact },
  }
  if changelog ~= nil then
    row.changelog = changelog
  end
  return row
end

-- Pure Lua policy: turns raw Perforce transport records into update candidates.
function perforce.candidates_from_raw(raw, name)
  if type(raw) ~= "table" then
    error("perforce.candidates_from_raw expects a table")
  end
  local transport = raw.transport or "p4_cli"
  local source_id = raw.source_id or "perforce"
  local mode = raw.mode or "file"
  local limit = tonumber(raw.limit) or 20
  local archive_zip = raw.archive_zip == true
  local records = raw.records or {}
  local version_by_change = raw.version_by_change or {}
  local label_pins = raw.label_pins or {}

  local candidates = {}

  if mode == "file" then
    for _, rec in ipairs(records) do
      local depot_file = extract_str(rec, { "depotFile" }) or raw.depot_path
      local action = extract_str(rec, { "action", "headAction" })
      local rev = extract_uint(rec, { "rev", "revision", "headRev" })
      if depot_file ~= nil and not is_deleted_action(action) and rev ~= nil then
        local change = extract_uint(rec, { "change", "changelist", "headChange" })
        local size = extract_uint(rec, { "fileSize", "size" })
        local changelog = extract_str(rec, { "desc", "description" })
        local revision_pin = "#" .. tostring(rev)
        local version = change ~= nil
            and ("#" .. tostring(rev) .. " (CL " .. tostring(change) .. ")")
            or ("#" .. tostring(rev))
        local file_name = default_file_name_for_path(depot_file, revision_pin, false)
        local download_url = build_perforce_download_url(
          source_id,
          depot_file,
          revision_pin,
          false,
          transport,
          file_name
        )
        candidates[#candidates + 1] = make_candidate_row(version, changelog, file_name, download_url, size)
        if #candidates >= limit then
          break
        end
      end
    end
  elseif mode == "changes" then
    local artifact_path = raw.artifact_path or raw.depot_path or "//depot/artifact"
    for _, rec in ipairs(records) do
      local cl = extract_uint(rec, { "change", "id" })
      if cl ~= nil then
        local cl_key = tostring(cl)
        local desc = extract_str(rec, { "desc", "description" })
        local revision_pin = "@" .. cl_key
        local vf_version = version_by_change[cl_key]
        local version = (type(vf_version) == "string" and trim(vf_version) ~= "")
            and trim(vf_version)
            or ("CL " .. cl_key)
        local file_name = default_file_name_for_path(artifact_path, revision_pin, archive_zip)
        local download_url = build_perforce_download_url(
          source_id,
          artifact_path,
          revision_pin,
          archive_zip,
          transport,
          file_name
        )
        candidates[#candidates + 1] = make_candidate_row(version, desc, file_name, download_url, nil)
        if #candidates >= limit then
          break
        end
      end
    end
  elseif mode == "labels" then
    local target_path = raw.artifact_path or raw.depot_path or "//depot/artifact"
    for _, rec in ipairs(records) do
      local label = extract_str(rec, { "label" })
      if label ~= nil then
        local desc = extract_str(rec, { "Description", "desc" })
        local resolved = label_pins[label]
        local revision_pin = (type(resolved) == "table" and type(resolved.pin) == "string" and resolved.pin ~= "")
            and resolved.pin
            or ("@" .. label)
        local file_name = default_file_name_for_path(target_path, revision_pin, archive_zip)
        local download_url = build_perforce_download_url(
          source_id,
          target_path,
          revision_pin,
          archive_zip,
          transport,
          file_name
        )
        candidates[#candidates + 1] = make_candidate_row(label, desc, file_name, download_url, nil)
        if #candidates >= limit then
          break
        end
      end
    end
  else
    error("unsupported perforce tracking mode: " .. tostring(mode))
  end

  local envelope = {
    provider = "perforce",
    transport = transport,
    candidates = candidates,
    diagnostics = {},
  }
  if type(name) == "string" and trim(name) ~= "" then
    envelope.name = trim(name)
  end
  return envelope
end

function perforce.candidates(spec)
  if type(spec) ~= "table" then
    error("perforce.candidates expects a table")
  end
  local host_spec = {
    source_id = optional_string(spec, "source_id"),
    p4port = optional_string(spec, "p4port"),
    swarm_url = optional_string(spec, "swarm_url"),
    username = optional_string(spec, "username"),
    unicode_server = spec.unicode_server == true,
    client = optional_string(spec, "client"),
    ssl_fingerprint = optional_string(spec, "ssl_fingerprint"),
    p4_path = optional_string(spec, "p4_path"),
    transport = optional_string(spec, "transport"),
    mode = optional_string(spec, "mode"),
    depot_path = optional_string(spec, "depot_path"),
    artifact_path = optional_string(spec, "artifact_path"),
    version_file = optional_string(spec, "version_file"),
    label_pattern = optional_string(spec, "label_pattern"),
    archive_zip = spec.archive_zip == true,
    limit = optional_number(spec, "limit"),
    name = optional_string(spec, "name"),
  }
  local raw = resolve_perforce_query()(host_spec)
  return perforce.candidates_from_raw(raw, host_spec.name)
end

function perforce.package(spec)
  if type(spec) ~= "table" then
    error("perforce.package expects a table")
  end
  local result = perforce.candidates(spec)
  local candidates = result.candidates or {}
  if spec.install ~= nil then
    for _, candidate in ipairs(candidates) do
      candidate.install = spec.install
    end
  end
  local pkg = {
    name = spec.name or result.name or "perforce-package",
    source_priority = { "perforce" },
    updates = candidates,
    builtin_version = spec.builtin_version,
  }
  return package_version(pkg)
end

return perforce
