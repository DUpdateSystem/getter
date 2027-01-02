-- Repology Lua provider (https://repology.org/api/v1/project/{project}).

local common = require("luaclass.registry_common")

local M = {}

function M.parse_packages(items, opts)
  opts = opts or {}
  local want_repo = common.non_empty(opts.repo)
  local want_subrepo = common.non_empty(opts.subrepo)
  local want_status = common.non_empty(opts.status)
  local entries = {}

  for _, pkg in ipairs(items or {}) do
    if type(pkg) == "table" and type(pkg.version) == "string" and pkg.version ~= "" then
      local repo_ok = want_repo == nil or pkg.repo == want_repo
      local subrepo_ok = want_subrepo == nil or pkg.subrepo == want_subrepo
      local status_ok
      if want_status ~= nil then
        status_ok = pkg.status == want_status
      elseif want_repo ~= nil then
        status_ok = true
      else
        status_ok = pkg.status == "newest" or pkg.status == "unique" or pkg.status == "devel"
      end
      if repo_ok and subrepo_ok and status_ok then
        entries[#entries + 1] = {
          version = pkg.version,
          _prerelease = pkg.status == "devel",
        }
      end
    end
  end

  return common.filter_and_sort(entries, opts)
end

function M.package_version(opts)
  local project = common.require_string(opts, "project", "repology")
  local base_url = common.trim_trailing_slash(common.non_empty(opts.base_url) or "https://repology.org")
  local url = base_url .. "/api/v1/project/" .. common.url_encode(project)
  local data
  if type(opts.json) == "string" then
    data = getter.json.decode(opts.json)
  else
    data = common.fetch_json({
      provider = "repology",
      permission_id = opts.permission_id or "repology",
      cache_key = "repology:" .. project,
      url = url,
      headers = {
        Accept = "application/json",
        ["User-Agent"] = "getter/1.0 (+https://github.com/DUpdateSystem/getter)",
      },
    }).value
  end
  local candidates = M.parse_packages(data, opts)
  return common.build_package("repology", opts.display_name or project, opts, function()
    return candidates
  end)
end

return M
