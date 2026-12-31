local M = {}

function M.list_installed(spec)
  spec = spec or {}
  return provider.platform.list_installed({
    provider = "windows_apps",
    root = spec.root,
  })
end

function M.check_candidates(spec)
  assert(type(spec) == "table", "windows_apps.check_candidates requires a table argument")
  return provider.platform.check_candidates({
    provider = "windows_apps",
    package_id = spec.package_id or spec.id or spec.name,
    root = spec.root,
    api_base_url = spec.api_base_url,
    cask = spec.cask,
  })
end

return M
