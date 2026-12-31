-- Azure DevOps Services & self-hosted Azure DevOps Server provider over generic getter.http + getter.cache.
--
-- Cloud:       https://dev.azure.com/{org}/{project}/_git/{repo}
-- Self-hosted: https://{host}/{collection}/{project}/_git/{repo}
-- Tags API:    {base}/{org_or_collection}/{project}/_apis/git/repositories/{repo}/refs?filter=tags&api-version=7.1
-- Archive URL: {base}/{org_or_collection}/{project}/_apis/git/repositories/{repo}/items?versionDescriptor.versionType=tag&versionDescriptor.version={tag}&$format=zip&api-version=7.1
-- Auth:        azure_devops.pat (for dev.azure.com / *.visualstudio.com) OR
--              host-scoped azure_devops.host.<seg>.pat (for self-hosted Azure DevOps Server).

local http_cache = require("luaclass.http_cache")

local azure_devops_releases = {}

local DEFAULT_BASE_URL = "https://dev.azure.com"
local DEFAULT_API_VERSION = "7.1"
local CACHE_VERSION = "azure-devops-releases-v1"

local function trim_trailing_slash(s)
  return (string.gsub(s, "/+$", ""))
end

local function non_empty_string(v)
  if type(v) == "string" and v ~= "" then
    return v
  end
  return nil
end

local function url_encode_component(s)
  return (
    string.gsub(s, "([^%w%-_%.~])", function(c)
      return string.format("%%%02X", string.byte(c))
    end)
  )
end

local function extract_host(url)
  return non_empty_string(string.match(string.lower(url or ""), "^https?://([^/:?#]+)"))
end

local function is_cloud_or_loopback_host(host)
  if not non_empty_string(host) then
    return true
  end
  return host == "dev.azure.com"
    or string.match(host, "%.visualstudio%.com$") ~= nil
    or host == "localhost"
    or host == "[::1]"
    or string.match(host, "^127%.%d+%.%d+%.%d+$") ~= nil
end

local function resolve_secret_ref(base_url)
  local host = extract_host(base_url)
  if host ~= nil and not is_cloud_or_loopback_host(host) then
    if
      type(getter) == "table"
      and type(getter.secrets) == "table"
      and type(getter.secrets.host_ref) == "function"
    then
      local scoped = getter.secrets.host_ref("azure_devops", host, "pat")
      if non_empty_string(scoped) then
        return scoped
      end
    end
    local seg = "h_" .. string.gsub(string.gsub(host, "%.", "__"), "[^a-z0-9_]", "_")
    return "azure_devops.host." .. seg .. ".pat"
  end
  return "azure_devops.pat"
end

local function has_secret(secret_ref)
  if
    type(getter_builtin) == "table"
    and type(getter_builtin.secrets) == "table"
    and type(getter_builtin.secrets.has) == "function"
  then
    return getter_builtin.secrets.has(secret_ref) == true
  end
  if
    type(getter) == "table"
    and type(getter.secrets) == "table"
    and type(getter.secrets.has) == "function"
  then
    return getter.secrets.has(secret_ref) == true
  end
  return false
end

local function regex_matches(pattern, text)
  if
    type(getter) == "table"
    and type(getter.regex) == "table"
    and type(getter.regex.is_match) == "function"
  then
    return getter.regex.is_match(pattern, text)
  end
  return string.find(text, pattern) ~= nil
end

local function normalize_tags(body)
  local decoded = getter.json.decode(body)
  if type(decoded) ~= "table" then
    error("Azure DevOps refs response must be a JSON object")
  end
  local items = type(decoded.value) == "table" and decoded.value or {}
  local tags = {}
  for _, entry in ipairs(items) do
    if type(entry) == "table" and non_empty_string(entry.name) then
      local tag = string.match(entry.name, "^refs/tags/(.+)$") or entry.name
      tags[#tags + 1] = {
        tag = tag,
        object_id = entry.objectId,
      }
    end
  end
  return tags
end

function azure_devops_releases.release_candidates(spec)
  if type(spec) ~= "table" then
    error("azure_devops_releases.release_candidates expects a table")
  end

  local org = non_empty_string(spec.org) or non_empty_string(spec.collection)
  if org == nil then
    error("azure_devops_releases requires non-empty string field 'org' or 'collection'")
  end
  local project = non_empty_string(spec.project)
  if project == nil then
    error("azure_devops_releases requires non-empty string field 'project'")
  end
  local repo = non_empty_string(spec.repo)
  if repo == nil then
    error("azure_devops_releases requires non-empty string field 'repo'")
  end

  local base_url = DEFAULT_BASE_URL
  if non_empty_string(spec.base_url) then
    base_url = trim_trailing_slash(spec.base_url)
  elseif non_empty_string(spec.host) then
    local h = trim_trailing_slash(spec.host)
    base_url = string.match(h, "^https?://") and h or ("https://" .. h)
  end

  local api_version = non_empty_string(spec.api_version) or DEFAULT_API_VERSION
  local is_private = spec.private == true or spec.visibility == "private"
  local secret_ref = resolve_secret_ref(base_url)
  local skip_mirror = has_secret(secret_ref) or is_private

  local repo_base = base_url
    .. "/"
    .. url_encode_component(org)
    .. "/"
    .. url_encode_component(project)
    .. "/_apis/git/repositories/"
    .. url_encode_component(repo)

  local refs_url = repo_base .. "/refs?filter=tags&api-version=" .. api_version
  local cache_key = "azure_devops:" .. CACHE_VERSION .. ":tags:" .. repo_base

  local fetched = http_cache.fetch_json({
    cache_key = cache_key,
    provider = "azure_devops",
    url = refs_url,
    headers = {
      ["Accept"] = "application/json",
      ["User-Agent"] = "UpgradeAll-getter",
    },
    auth_secret = secret_ref,
    permission_id = "azure_devops",
    use_builtin_http = skip_mirror,
    check_permission = true,
    parse = normalize_tags,
    report_error = function(http_res, err_msg, has_stale)
      if type(getter.provider) == "table" and type(getter.provider.report_error) == "function" then
        local status = type(http_res) == "table" and http_res.status or nil
        local message = status ~= nil
            and ("Azure DevOps refs request failed: http status: " .. tostring(status))
          or err_msg
        return getter.provider.report_error(
          "azure_devops",
          base_url,
          status,
          message,
          has_stale,
          nil
        )
      end
      return nil
    end,
  })

  local asset_spec = type(spec.asset) == "table" and spec.asset or {}
  local include_pat = non_empty_string(asset_spec.include) or non_empty_string(spec.asset_include)
  local exclude_pat = non_empty_string(asset_spec.exclude) or non_empty_string(spec.asset_exclude)

  local candidates = {}
  local tags = type(fetched.value) == "table" and fetched.value or {}
  -- Return newest tags first (reverse alphabetical / reverse list order)
  for i = #tags, 1, -1 do
    local entry = tags[i]
    if type(entry) == "table" and non_empty_string(entry.tag) then
      local file_name = repo .. "-" .. entry.tag .. ".zip"
      local ok = true
      if include_pat ~= nil and not regex_matches(include_pat, file_name) then
        ok = false
      end
      if ok and exclude_pat ~= nil and regex_matches(exclude_pat, file_name) then
        ok = false
      end
      if ok then
        local zip_url = repo_base
          .. "/items?versionDescriptor.versionType=tag&versionDescriptor.version="
          .. url_encode_component(entry.tag)
          .. "&$format=zip&api-version="
          .. api_version
        candidates[#candidates + 1] = {
          version = entry.tag,
          source = "azure_devops",
          artifacts = {
            {
              name = file_name,
              url = zip_url,
              file_name = file_name,
            },
          },
        }
      end
    end
  end

  local envelope = {
    provider = "azure_devops",
    request = "releases",
    owner = org .. "/" .. project,
    repo = repo,
    cache_key = cache_key,
    source = fetched.source,
    revalidated = fetched.revalidated == true,
    candidates = #candidates > 0 and candidates or nil,
    diagnostics = fetched.diagnostics or {},
  }
  if
    type(getter) == "table"
    and type(getter.provider) == "table"
    and type(getter.provider.record_call) == "function"
  then
    getter.provider.record_call(envelope)
  end
  return envelope
end

return azure_devops_releases
