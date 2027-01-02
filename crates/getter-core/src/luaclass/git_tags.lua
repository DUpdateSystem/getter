-- Arbitrary Git repository tag provider.
--
-- Queries remote Git tags (refs/tags/*) via the low-level
-- `getter_builtin.provider.git.list_tags` transport primitive, then applies
-- tag filtering, prerelease policy, version ranking, and `getter-git-archive://`
-- artifact construction in Lua.

local git_tags = {}

local function trim(s)
  return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

local function require_string(tbl, field)
  local value = tbl[field]
  if type(value) ~= "string" or trim(value) == "" then
    error("git_tags requires non-empty string field '" .. field .. "'")
  end
  return trim(value)
end

local function optional_trimmed_string(tbl, field)
  local value = tbl[field]
  if value == nil or value == "" then
    return nil
  end
  if type(value) ~= "string" then
    error("git_tags field '" .. field .. "' must be a string")
  end
  local t = trim(value)
  if t == "" then
    return nil
  end
  return t
end

local function optional_raw_string(tbl, field)
  local value = tbl[field]
  if value == nil or value == "" then
    return nil
  end
  if type(value) ~= "string" then
    error("git_tags field '" .. field .. "' must be a string")
  end
  return value
end

local function resolve_git_list_tags()
  if type(getter_builtin) == "table"
      and type(getter_builtin.provider) == "table"
      and type(getter_builtin.provider.git) == "table"
      and type(getter_builtin.provider.git.list_tags) == "function" then
    return getter_builtin.provider.git.list_tags
  end
  if type(getter) == "table"
      and type(getter.provider) == "table"
      and type(getter.provider.git) == "table"
      and type(getter.provider.git.list_tags) == "function" then
    return getter.provider.git.list_tags
  end
  error("luaclass.git_tags requires operation-installed getter_builtin.provider.git.list_tags")
end

local function regex_is_match(pattern, text, field_name)
  if type(getter) == "table"
      and type(getter.regex) == "table"
      and type(getter.regex.is_match) == "function" then
    local ok, matched = pcall(getter.regex.is_match, pattern, text)
    if not ok then
      error("invalid " .. field_name .. " regex '" .. pattern .. "': " .. tostring(matched))
    end
    return matched
  end
  return string.find(text, pattern) ~= nil
end

local function compare_versions(a, b)
  if type(getter_builtin) == "table"
      and type(getter_builtin.version) == "table"
      and type(getter_builtin.version.compare) == "function" then
    return getter_builtin.version.compare(a, b)
  end
  if type(getter) == "table"
      and type(getter.version) == "table"
      and type(getter.version.compare) == "function" then
    return getter.version.compare(a, b)
  end
  if a == b then
    return 0
  end
  return a < b and -1 or 1
end

local function is_prerelease_git_tag(tag)
  local lower = string.lower(tag)
  return string.find(lower, "-alpha", 1, true) ~= nil
      or string.find(lower, "-beta", 1, true) ~= nil
      or string.find(lower, "-rc", 1, true) ~= nil
      or string.find(lower, "-dev", 1, true) ~= nil
      or string.find(lower, "-pre", 1, true) ~= nil
      or string.find(lower, ".alpha", 1, true) ~= nil
      or string.find(lower, ".beta", 1, true) ~= nil
      or string.find(lower, ".rc", 1, true) ~= nil
end

local function percent_encode_query_component(input)
  return (string.gsub(input, "([^A-Za-z0-9%-%_%.%~])", function(c)
    return string.format("%%%02X", string.byte(c))
  end))
end

local function build_git_archive_url(remote_url, tag, root_prefix, source_id, ssh_key_ref, isolated_ssh_keys)
  local out = "getter-git-archive://tag?url="
      .. percent_encode_query_component(remote_url)
      .. "&tag="
      .. percent_encode_query_component(tag)
  if type(root_prefix) == "string" then
    local p = trim(root_prefix)
    if p ~= "" then
      out = out .. "&name=" .. percent_encode_query_component(p)
    end
  end
  if type(source_id) == "string" then
    local sid = trim(source_id)
    if sid ~= "" then
      out = out .. "&source_id=" .. percent_encode_query_component(sid)
    end
  end
  if type(ssh_key_ref) == "string" then
    local kr = trim(ssh_key_ref)
    if kr ~= "" then
      out = out .. "&ssh_key_ref=" .. percent_encode_query_component(kr)
    end
  end
  if isolated_ssh_keys == true then
    out = out .. "&isolated_ssh_keys=1"
  end
  return out
end

local function sanitize_tag_for_filename(raw_tag)
  return (string.gsub(raw_tag, "[^A-Za-z0-9%.%-%_]", "_"))
end

local function fallback_repo_name_from_url(url)
  local cleaned = string.gsub(url, "/+$", "")
  local last = string.match(cleaned, "([^/:]+)$") or "git-repo"
  last = string.gsub(last, "%.git$", "")
  if last == "" then
    return "git-repo"
  end
  return last
end

-- Pure Lua policy function: filters, ranks, and builds candidate rows from raw remote tags.
function git_tags.candidates_from_tags(raw_tags, spec)
  if type(spec) ~= "table" then
    error("git_tags.candidates_from_tags expects a spec table")
  end
  local url = require_string(spec, "url")
  local explicit_name = optional_trimmed_string(spec, "name")
  local tag_prefix = optional_raw_string(spec, "tag_prefix")
  local tag_include = optional_raw_string(spec, "tag_include")
  local tag_exclude = optional_raw_string(spec, "tag_exclude")
  local include_prerelease = spec.include_prerelease == true
  local source_id = optional_trimmed_string(spec, "source_id")
  local ssh_key_ref = optional_trimmed_string(spec, "ssh_key_ref")
  local isolated_ssh_keys = spec.isolated_ssh_keys == true

  -- Validate regex patterns up front even when raw_tags is empty.
  if tag_include ~= nil then
    regex_is_match(tag_include, "", "tag_include")
  end
  if tag_exclude ~= nil then
    regex_is_match(tag_exclude, "", "tag_exclude")
  end

  local repo_name = explicit_name or optional_trimmed_string(spec, "repo_name") or fallback_repo_name_from_url(url)

  local filtered = {}
  for _, entry in ipairs(raw_tags or {}) do
    local tag_name = type(entry) == "table" and entry.name or entry
    if type(tag_name) == "string" and tag_name ~= "" then
      local keep = true
      if tag_include ~= nil and not regex_is_match(tag_include, tag_name, "tag_include") then
        keep = false
      end
      if keep and tag_exclude ~= nil and regex_is_match(tag_exclude, tag_name, "tag_exclude") then
        keep = false
      end
      if keep and not include_prerelease and is_prerelease_git_tag(tag_name) then
        keep = false
      end
      local version = tag_name
      if keep and tag_prefix ~= nil then
        if string.sub(tag_name, 1, #tag_prefix) == tag_prefix then
          local rest = string.sub(tag_name, #tag_prefix + 1)
          if rest ~= "" then
            version = rest
          else
            keep = false
          end
        else
          keep = false
        end
      end
      if keep then
        filtered[#filtered + 1] = { version = version, raw_tag = tag_name }
      end
    end
  end

  -- Prefer version-like tags (containing at least one ASCII digit); fall back to all tags if none look numeric.
  local has_version_like = false
  for _, item in ipairs(filtered) do
    if string.find(item.version, "%d") ~= nil then
      has_version_like = true
      break
    end
  end
  if has_version_like then
    local version_like = {}
    for _, item in ipairs(filtered) do
      if string.find(item.version, "%d") ~= nil then
        version_like[#version_like + 1] = item
      end
    end
    filtered = version_like
    table.sort(filtered, function(a, b)
      local cmp = compare_versions(b.version, a.version)
      if cmp ~= 0 then
        return cmp < 0
      end
      return b.raw_tag < a.raw_tag
    end)
  else
    table.sort(filtered, function(a, b)
      return b.raw_tag < a.raw_tag
    end)
  end

  local candidates = {}
  for _, item in ipairs(filtered) do
    local safe_tag = sanitize_tag_for_filename(item.raw_tag)
    local prefix = repo_name .. "-" .. safe_tag
    local file_name = prefix .. ".zip"
    local archive_url = build_git_archive_url(
      url,
      item.raw_tag,
      prefix,
      source_id,
      ssh_key_ref,
      isolated_ssh_keys
    )
    candidates[#candidates + 1] = {
      version = item.version,
      source = "git",
      artifacts = {
        {
          name = file_name,
          file_name = file_name,
          url = archive_url,
        },
      },
    }
  end

  return {
    provider = "git",
    request = "tags",
    url = url,
    repo_name = repo_name,
    candidates = candidates,
    diagnostics = {},
  }
end

function git_tags.tag_candidates(spec)
  if type(spec) ~= "table" then
    error("git_tags.tag_candidates expects a table")
  end
  local url = require_string(spec, "url")
  local listed = resolve_git_list_tags()({
    url = url,
    source_id = optional_trimmed_string(spec, "source_id"),
    ssh_key_ref = optional_trimmed_string(spec, "ssh_key_ref"),
    isolated_ssh_keys = spec.isolated_ssh_keys == true,
  })
  return git_tags.candidates_from_tags(listed.tags or {}, {
    url = listed.url or url,
    name = optional_trimmed_string(spec, "name"),
    repo_name = listed.repo_name,
    tag_prefix = optional_raw_string(spec, "tag_prefix"),
    tag_include = optional_raw_string(spec, "tag_include"),
    tag_exclude = optional_raw_string(spec, "tag_exclude"),
    include_prerelease = spec.include_prerelease == true,
    source_id = optional_trimmed_string(spec, "source_id"),
    ssh_key_ref = optional_trimmed_string(spec, "ssh_key_ref"),
    isolated_ssh_keys = spec.isolated_ssh_keys == true,
  })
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
    builtin_version = spec.builtin_version,
  }
  return package_version(pkg)
end

return git_tags
