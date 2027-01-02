-- Windows self-update release selection policy.
--
-- Ported from UpgradeAll's Dart windows_self.dart downloadLatestWindowsInstaller:
-- picks the newest non-draft GitHub release that ships the installer for the
-- requested architecture, plus its SHA256SUMS asset and GitHub asset digest.
-- Rust performs the HTTP requests and file writes through getter's configured
-- agent and mirror expansion.

local self_update = {}

-- Dart String.trim removes code units <= U+0020.
local function trim_dart(s)
  return (s:gsub("^[%z\1-\32]+", ""):gsub("[%z\1-\32]+$", ""))
end

function self_update.windows_installer_asset_name(arch)
  return "UpgradeAll-windows-" .. tostring(arch) .. ".exe"
end

local function asset_digest(asset)
  local raw = asset.digest
  if type(raw) == "string" and raw:sub(1, 7) == "sha256:" then
    return raw:sub(8)
  end
  return nil
end

--- Selects the installer from a GitHub releases API array.
--- Returns { installer_url, sums_url?, digest?, asset_name } or nil.
function self_update.select_windows_installer(releases, arch)
  local asset_name = self_update.windows_installer_asset_name(arch)
  if type(releases) ~= "table" then
    return nil
  end
  for _, release in ipairs(releases) do
    if type(release) == "table" and release.draft ~= true and type(release.assets) == "table" then
      local installer_url, sums_url, digest = nil, nil, nil
      for _, asset in ipairs(release.assets) do
        if type(asset) == "table" then
          if asset.name == asset_name then
            installer_url = asset.browser_download_url
            digest = asset_digest(asset)
          elseif asset.name == "SHA256SUMS" then
            sums_url = asset.browser_download_url
          end
        end
      end
      if installer_url ~= nil then
        return {
          installer_url = installer_url,
          sums_url = sums_url,
          digest = digest,
          asset_name = asset_name,
        }
      end
    end
  end
  return nil
end

--- Parses a coreutils-format SHA256SUMS file for asset_name.
function self_update.sha256_from_sums(sums, asset_name)
  if type(sums) ~= "string" then
    return nil
  end
  for line in (sums .. "\n"):gmatch("([^\n]*)\n") do
    line = trim_dart(line)
    local hex, name = line:match("^\\?(%x+)%s+%*?(.-)%s*$")
    if hex ~= nil and #hex == 64 then
      if name:sub(1, 2) == "./" then
        name = name:sub(3)
      end
      if name == asset_name then
        return hex:lower()
      end
    end
  end
  return nil
end

self_update.releases_url = "https://api.github.com/repos/DUpdateSystem/UpgradeAll/releases?per_page=10"

return self_update
