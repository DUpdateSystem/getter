-- Arbitrary Git repository tag provider.
--
-- Queries remote Git tags (refs/tags/*) without performing a full clone,
-- ranks tags by version, and exposes each tag as a downloadable .zip source
-- archive via getter's built-in git archive download transport.

local git_tags = {}

local function require_string(tbl, field)
  local value = tbl[field]
  if type(value) ~= "string" or value == "" then
    error("git_tags requires non-empty string field '" .. field .. "'")
  end
  return value
end

local function optional_string(tbl, field)
  local value = tbl[field]
  if value == nil or value == "" then
    return nil
  end
  if type(value) ~= "string" then
    error("git_tags field '" .. field .. "' must be a string")
  end
  return value
end

local function resolve_git_tag_provider()
  if type(getter_builtin) == "table"
      and type(getter_builtin.provider) == "table"
      and type(getter_builtin.provider.git) == "table"
      and type(getter_builtin.provider.git.tag_candidates) == "function" then
    return getter_builtin.provider.git.tag_candidates
  end
  if type(getter) == "table"
      and type(getter.provider) == "table"
      and type(getter.provider.git) == "table"
      and type(getter.provider.git.tag_candidates) == "function" then
    return getter.provider.git.tag_candidates
  end
  error("luaclass.git_tags requires operation-installed getter_builtin.provider.git.tag_candidates")
end

function git_tags.tag_candidates(spec)
  if type(spec) ~= "table" then
    error("git_tags.tag_candidates expects a table")
  end
  local host_spec = {
    url = require_string(spec, "url"),
    name = optional_string(spec, "name"),
    tag_prefix = optional_string(spec, "tag_prefix"),
    tag_include = optional_string(spec, "tag_include"),
    tag_exclude = optional_string(spec, "tag_exclude"),
    include_prerelease = spec.include_prerelease == true,
    source_id = optional_string(spec, "source_id"),
    ssh_key_ref = optional_string(spec, "ssh_key_ref"),
    isolated_ssh_keys = spec.isolated_ssh_keys == true,
  }
  return resolve_git_tag_provider()(host_spec)
end

function git_tags.package(spec)
  if type(spec) ~= "table" then
    error("git_tags.package expects a table")
  end
  local result = git_tags.tag_candidates(spec)
  local candidates = result.candidates or {}
  if spec.install ~= nil then
    for _, candidate in ipairs(candidates) do
      candidate.install = spec.install
    end
  end
  local pkg = {
    name = spec.name or result.repo_name or "git-repo",
    source_priority = { "git" },
    updates = candidates,
  }
  return package_version(pkg)
end

return git_tags
