#!/bin/upa-lua v1
-- Built-in Perforce (Helix Core / Swarm) update source module.
-- Supports tracking single depot files, directory/stream changelists (with optional
-- version_file), and labels via official p4 CLI or Swarm v11 HTTP API.

local perforce = {}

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

local function resolve_perforce_provider()
  if type(getter_builtin) == "table"
      and type(getter_builtin.provider) == "table"
      and type(getter_builtin.provider.perforce) == "table"
      and type(getter_builtin.provider.perforce.candidates) == "function" then
    return getter_builtin.provider.perforce.candidates
  end
  if type(getter) == "table"
      and type(getter.provider) == "table"
      and type(getter.provider.perforce) == "table"
      and type(getter.provider.perforce.candidates) == "function" then
    return getter.provider.perforce.candidates
  end
  error("luaclass.perforce requires operation-installed getter_builtin.provider.perforce.candidates")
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
  return resolve_perforce_provider()(host_spec)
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
  }
  return package_version(pkg)
end

return perforce
