-- Built-in companion checksum asset discovery helper for release providers.
--
-- Given a list of release asset entries ({ name = ..., url = ... }) and a
-- selected binary asset name, returns the best matching companion SHA-256
-- checksum URL (if any):
--   1. Exact sidecar: <asset>.sha256, <asset>.sha256sum, <asset>.sha256.txt
--   2. Release-wide manifest: SHA256SUMS, sha256sums.txt, checksums.txt, etc.
-- Never errors and returns nil when no companion checksum asset exists.

local checksums = {}

local MANIFEST_NAMES = {
  ["sha256sums"] = true,
  ["sha256sums.txt"] = true,
  ["sha256sum"] = true,
  ["sha256sum.txt"] = true,
  ["checksums.txt"] = true,
  ["checksums.sha256"] = true,
  ["checksums"] = true,
  ["sha256.txt"] = true,
}

local function non_empty_string(value)
  if type(value) == "string" and #value > 0 then
    return value
  end
  return nil
end

function checksums.is_checksum_asset_name(name)
  if not non_empty_string(name) then
    return false
  end
  local lower = string.lower(name)
  if MANIFEST_NAMES[lower] then
    return true
  end
  if
    string.sub(lower, -7) == ".sha256"
    or string.sub(lower, -10) == ".sha256sum"
    or string.sub(lower, -11) == ".sha256.txt"
  then
    return true
  end
  return false
end

function checksums.find_checksum_url(entries, asset_name)
  if type(entries) ~= "table" or not non_empty_string(asset_name) then
    return nil
  end
  if checksums.is_checksum_asset_name(asset_name) then
    return nil
  end

  local target_lower = string.lower(asset_name)
  local sidecar_exact = {
    [target_lower .. ".sha256"] = true,
    [target_lower .. ".sha256sum"] = true,
    [target_lower .. ".sha256.txt"] = true,
  }

  local manifest_url = nil
  for _, entry in ipairs(entries) do
    if type(entry) == "table" and non_empty_string(entry.name) and non_empty_string(entry.url) then
      local lower = string.lower(entry.name)
      if sidecar_exact[lower] then
        return entry.url
      end
      if manifest_url == nil and MANIFEST_NAMES[lower] then
        manifest_url = entry.url
      end
    end
  end

  return manifest_url
end

return checksums
