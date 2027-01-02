-- Latest GitLab commit source implemented in Lua (legacy "Gitlab Commit" hub).

local gitlab_commit = {}

local PROVIDER_ID = "gitlab-commit"
local DEFAULT_API_BASE_URL = "https://gitlab.com/api/v4"
local USER_AGENT = "UpgradeAll-getter"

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

local function url_host(url)
  local rest = url:match("://([^/?#]+)") or url
  local host = rest:match("^([^:]+)") or rest
  return string.lower(host)
end

function gitlab_commit.parse_commits_json(raw)
  if type(raw) ~= "string" then
    error("failed to parse GitLab commits JSON: expected string")
  end
  if raw:match("^%s*%[") == nil then
    error("failed to parse GitLab commits JSON: expected JSON array")
  end
  local ok, decoded = pcall(getter.json.decode, raw)
  if not ok then
    error("failed to parse GitLab commits JSON: " .. tostring(decoded))
  end
  return decoded
end

function gitlab_commit.commit_to_candidate(commit)
  if type(commit) ~= "table" then
    error("GitLab commit entry must be a table")
  end
  local revision = trim(commit.id)
  if revision == nil then
    error("GitLab commit id is empty")
  end
  local version = trim(commit.short_id) or revision
  local name = version .. ".commit"
  local changelog = nil
  if type(commit.message) == "string" then
    changelog = commit.message
  elseif type(commit.title) == "string" then
    changelog = commit.title
  end
  local web_url = type(commit.web_url) == "string" and commit.web_url or ""
  return {
    version = version,
    changelog = changelog,
    channel = "commit",
    source = PROVIDER_ID,
    artifacts = {
      {
        name = name,
        url = web_url,
        content_type = "text/html",
        file_name = name,
        sha256 = revision,
        manual_only = false,
      },
    },
  }
end

function gitlab_commit.latest_commit(spec)
  if type(spec) ~= "table" then
    error("gitlab_commit.latest_commit expects a table")
  end
  local owner = trim(spec.owner)
  if owner == nil then
    error("owner is required")
  end
  local repo = trim(spec.repo)
  if repo == nil then
    error("repo is required")
  end
  local api = trim(spec.api_base_url) or DEFAULT_API_BASE_URL
  api = api:gsub("/+$", "")
  local url = api .. "/projects/" .. owner .. "%2F" .. repo .. "/repository/commits?per_page=1"
  local git_ref = trim(spec.ref)
  if git_ref ~= nil then
    url = url .. "&ref_name=" .. git_ref
  end

  local cache_key = PROVIDER_ID .. ":commit-v1:" .. url
  local mode = getter.cache.mode()
  local cached = getter.cache.get(cache_key)
  local latest = nil
  local source = nil

  if mode ~= "force_refresh" and cached ~= nil then
    latest = cached.value
    source = "cache"
  elseif mode == "cache_only" then
    error("provider cache-only miss for '" .. cache_key .. "' (" .. PROVIDER_ID .. ")")
  else
    local req = {
      url = url,
      headers = { ["User-Agent"] = USER_AGENT },
      permission_id = PROVIDER_ID,
    }
    if type(getter.secrets) == "table" and type(getter.secrets.host_ref) == "function" then
      local secret_ref = getter.secrets.host_ref("gitlab", url_host(url), "private_token")
      if getter.secrets.has(secret_ref) then
        req.auth_secret = secret_ref
      end
    end
    local resp = getter.http.get(req)
    if not resp.ok then
      error("GitLab commits request failed: http status: " .. tostring(resp.status))
    end
    local commits = gitlab_commit.parse_commits_json(resp.body)
    latest = commits[1]
    if latest == nil then
      error("GitLab commit list is empty")
    end
    source = "refreshed"
    getter.cache.put({
      key = cache_key,
      provider = PROVIDER_ID,
      value = latest,
      freshness = {},
      raw_body = resp.body,
    })
  end

  local candidate = gitlab_commit.commit_to_candidate(latest)
  return {
    operation = "gitlab.commit",
    provider = PROVIDER_ID,
    owner = owner,
    repo = repo,
    revision = latest.id,
    cache_key = cache_key,
    source = source,
    candidates = { candidate },
  }
end

function gitlab_commit.package(spec)
  local result = gitlab_commit.latest_commit(spec)
  return package_version({
    name = spec.name,
    installed = spec.installed,
    source_priority = { PROVIDER_ID },
    updates = result.candidates,
    builtin_version = false,
  })
end

return gitlab_commit
