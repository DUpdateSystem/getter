-- GitHub latest-commit live revision source implemented in Lua.

local gh_commit = {}

local PROVIDER_ID = "github"
local CACHE_VERSION = "github-latest-commit-v1"
local DEFAULT_API_BASE_URL = "https://api.github.com"
local DEFAULT_REF = "HEAD"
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

function gh_commit.parse_commit_json(raw)
  if type(raw) ~= "string" then
    error("GitHub provider parse failed: expected JSON string")
  end
  local ok, decoded = pcall(getter.json.decode, raw)
  if not ok then
    error("GitHub provider parse failed: " .. tostring(decoded))
  end
  if type(decoded) ~= "table" or type(decoded.sha) ~= "string" then
    error("GitHub provider parse failed: missing string field 'sha'")
  end
  local details = type(decoded.commit) == "table" and decoded.commit or {}
  local out = {
    sha = decoded.sha,
    commit = {
      message = type(details.message) == "string" and details.message or nil,
      author = type(details.author) == "table"
          and { date = type(details.author.date) == "string" and details.author.date or nil }
        or nil,
      committer = type(details.committer) == "table"
          and { date = type(details.committer.date) == "string" and details.committer.date or nil }
        or nil,
    },
  }
  if type(decoded.html_url) == "string" then
    out.html_url = decoded.html_url
  end
  return out
end

function gh_commit.live_revision(commit)
  if type(commit) ~= "table" then
    error("invalid GitHub commit: expected table")
  end
  local revision = trim(commit.sha)
  if revision == nil then
    error("invalid GitHub commit field sha: commit sha must not be empty")
  end
  local details = type(commit.commit) == "table" and commit.commit or {}
  local published_at = nil
  if type(details.author) == "table" and type(details.author.date) == "string" then
    published_at = details.author.date
  elseif type(details.committer) == "table" and type(details.committer.date) == "string" then
    published_at = details.committer.date
  end
  local out = {
    version = revision,
    revision = revision,
    live = true,
    source = PROVIDER_ID,
  }
  if published_at ~= nil then
    out.published_at = published_at
  end
  if type(commit.html_url) == "string" then
    out.html_url = commit.html_url
  end
  if type(details.message) == "string" then
    out.message = details.message
  end
  return out
end

function gh_commit.latest_commit(spec)
  if type(spec) ~= "table" then
    error("github_latest_commit.latest_commit expects a table")
  end
  local owner = trim(spec.owner)
  if owner == nil then
    error("missing owner")
  end
  local repo = trim(spec.repo)
  if repo == nil then
    error("missing repo")
  end
  local ref = trim(spec.ref) or DEFAULT_REF
  local api_base_url = trim(spec.api_base_url) or DEFAULT_API_BASE_URL
  local api_trimmed = api_base_url:gsub("/+$", "")
  local url = api_trimmed .. "/repos/" .. owner .. "/" .. repo .. "/commits/" .. ref
  local cache_key = PROVIDER_ID
    .. ":"
    .. CACHE_VERSION
    .. ":latest_commit:"
    .. getter.hash.sha512(api_base_url)
    .. ":"
    .. owner
    .. "/"
    .. repo
    .. "/"
    .. ref

  local mode = getter.cache.mode()
  local cached = getter.cache.get(cache_key)
  local commit = nil
  local source = nil

  if mode ~= "force_refresh" and cached ~= nil then
    commit = cached.value
    source = "cache"
  elseif mode == "cache_only" then
    error("provider cache-only miss for '" .. cache_key .. "' (" .. PROVIDER_ID .. ")")
  else
    local req = {
      url = url,
      headers = {
        ["User-Agent"] = USER_AGENT,
        ["Accept"] = "application/vnd.github+json",
      },
      permission_id = PROVIDER_ID,
    }
    if type(getter.secrets) == "table" and getter.secrets.has("github.token") then
      req.auth_secret = "github.token"
    end
    local resp = getter.http.get(req)
    if not resp.ok then
      error("GitHub latest-commit request failed: http status: " .. tostring(resp.status))
    end
    commit = gh_commit.parse_commit_json(resp.body)
    gh_commit.live_revision(commit)
    source = "refreshed"
    getter.cache.put({
      key = cache_key,
      provider = PROVIDER_ID,
      value = commit,
      freshness = {},
      raw_body = resp.body,
    })
  end

  local live = gh_commit.live_revision(commit)
  return {
    operation = "github.latest_commit",
    provider = PROVIDER_ID,
    api_base_url = api_base_url,
    owner = owner,
    repo = repo,
    ref = ref,
    cache_key = cache_key,
    source = source,
    live = true,
    version = live.version,
    revision = live.revision,
    latest_commit = live,
    commit = commit,
    builtin_version = false,
  }
end

return gh_commit
