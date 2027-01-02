-- GitLab Releases provider implemented in Lua over generic getter.http + getter.cache interfaces.
--
-- Features:
--   1. Conditional caching via luaclass.http_cache (If-None-Match / If-Modified-Since + 304 Not Modified).
--   2. PAT & private-repo mirror-skip policy:
--      - Authenticated requests (gitlab.private_token) and private repos NEVER apply mirror/URL rewrite
--        (always target the official GitLab origin directly; logged at info level only).
--      - Public repos' unauthenticated asset downloads still allow configured mirror rewrites.

local checksums = require("luaclass.checksums")
local release_assets = require("luaclass.release_assets")
local http_cache = require("luaclass.http_cache")

local gitlab_releases = {}

local DEFAULT_API_BASE_URL = "https://gitlab.com/api/v4"
local DEFAULT_WEB_BASE_URL = "https://gitlab.com"
local GITLAB_RELEASES_CACHE_VERSION = "gitlab-releases-v1"

local function trim_trailing_slash(s)
  return (string.gsub(s, "/+$", ""))
end

local function non_empty_string(v)
  if type(v) == "string" and v ~= "" then
    return v
  end
  return nil
end

local function require_string(tbl, field)
  local v = tbl[field]
  if type(v) ~= "string" or v == "" then
    error("gitlab_releases requires non-empty string field '" .. field .. "'")
  end
  return v
end

local function log_info(message)
  if
    type(getter) == "table"
    and type(getter.log) == "table"
    and type(getter.log.info) == "function"
  then
    getter.log.info("getter::provider::gitlab", message)
  end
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

local function rewrite_url_for_gitlab(url)
  if
    type(getter) == "table"
    and type(getter.url) == "table"
    and type(getter.url.rewrite) == "function"
  then
    local rewritten = getter.url.rewrite(url, "gitlab")
    if non_empty_string(rewritten) then
      return rewritten
    end
  end
  return url
end

local function is_official_or_loopback_gitlab_url(url)
  local lower = string.lower(url or "")
  if
    string.match(lower, "^https?://gitlab%.com[:/]")
    or lower == "https://gitlab.com"
    or string.match(lower, "^https?://localhost[:/]")
    or string.match(lower, "^https?://127%.%d+%.%d+%.%d+[:/]")
    or string.match(lower, "^https?://%[::1%][:/]")
  then
    return true
  end
  return false
end

local function encode_project_path(owner, repo)
  local path = owner .. "/" .. repo
  return (
    string.gsub(path, "([^%w%-_%.~])", function(c)
      return string.format("%%%02X", string.byte(c))
    end)
  )
end

local function file_name_from_url(url)
  local clean = string.match(url, "^([^?#]+)") or url
  local name = string.match(clean, "/([^/]+)$")
  if non_empty_string(name) then
    return name
  end
  return url
end

local function rewrite_gitlab_upload_url(url, project_id, web_base_url)
  if string.sub(url, 1, 9) == "/uploads/" and project_id ~= nil then
    return web_base_url .. "/-/project/" .. tostring(project_id) .. url
  end
  return url
end

local function is_apk_filename(name)
  return release_assets.is_apk_filename(name)
end

local function is_apk_asset(name, url, content_type)
  return release_assets.is_apk({ name = name, url = url, content_type = content_type })
end

local function artifact_file_name(name, url, content_type)
  return release_assets.saved_file_name(name, url, content_type)
end

local function link_mime(link)
  if type(link) ~= "table" then
    return nil
  end
  return link.content_type or link.mime_type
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

local function asset_matches(name, filter, url, content_type)
  if not non_empty_string(name) then
    return false
  end
  if non_empty_string(filter.include) then
    if not regex_matches(filter.include, name) then
      return false
    end
  end
  if non_empty_string(filter.exclude) then
    if regex_matches(filter.exclude, name) then
      return false
    end
  end
  return true
end

local function legacy_markdown_link_artifacts(description, project_id, web_base_url)
  local artifacts = {}
  local index = 1
  while true do
    local start = string.find(description, "[", index, true)
    if start == nil then
      break
    end
    local label_end = string.find(description, "]", start + 1, true)
    if label_end == nil then
      break
    end
    if string.sub(description, label_end + 1, label_end + 1) ~= "(" then
      index = start + 1
    else
      local url_end = string.find(description, ")", label_end + 2, true)
      if url_end == nil then
        break
      end
      local label = string.sub(description, start + 1, label_end - 1)
      local raw_url = string.sub(description, label_end + 2, url_end - 1)
      if label ~= "" and raw_url ~= "" then
        local url = rewrite_gitlab_upload_url(raw_url, project_id, web_base_url)
        artifacts[#artifacts + 1] = {
          name = label,
          url = url,
          file_name = label,
        }
      end
      index = url_end + 1
    end
  end
  return artifacts
end

local function build_candidates(releases, web_base_url, options)
  local candidates = {}
  local eligible_count = 0
  if type(releases) ~= "table" then
    return candidates, eligible_count
  end
  options = options or {}
  local legacy = options.legacy_host_builder == true
  if legacy and type(web_base_url) == "string" then
    web_base_url = string.gsub(web_base_url, "/+$", "")
  end

  for _, release in ipairs(releases) do
    if type(release) == "table" and not release.upcoming_release then
      local version = non_empty_string(release.tag_name) or non_empty_string(release.name)
      if version ~= nil then
        eligible_count = eligible_count + 1
        local artifacts = {}
        local checksum_entries = {}
        local assets = type(release.assets) == "table" and release.assets or {}
        if type(assets.links) == "table" then
          for _, link in ipairs(assets.links) do
            if type(link) == "table" and non_empty_string(link.url) then
              local raw_url = rewrite_gitlab_upload_url(link.url, release.project_id, web_base_url)
              local name = non_empty_string(link.name) or file_name_from_url(raw_url)
              local download_url = options.skip_asset_mirror and raw_url
                or rewrite_url_for_gitlab(raw_url)
              checksum_entries[#checksum_entries + 1] = { name = name, url = download_url }
            end
          end
        end
        if non_empty_string(release.description) then
          for label, target in
            string.gmatch(release.description, "%[([^%]]+)%]%((/uploads/[^%)]+)%)")
          do
            local raw_url = rewrite_gitlab_upload_url(target, release.project_id, web_base_url)
            local name = non_empty_string(label) or file_name_from_url(raw_url)
            local download_url = options.skip_asset_mirror and raw_url
              or rewrite_url_for_gitlab(raw_url)
            checksum_entries[#checksum_entries + 1] = { name = name, url = download_url }
          end
        end
        if type(assets.links) == "table" then
          for _, link in ipairs(assets.links) do
            if type(link) == "table" and non_empty_string(link.url) then
              local raw_url = rewrite_gitlab_upload_url(link.url, release.project_id, web_base_url)
              local name = non_empty_string(link.name) or file_name_from_url(raw_url)
              if asset_matches(name, options.asset_filter, raw_url, link_mime(link)) then
                local download_url = options.skip_asset_mirror and raw_url
                  or rewrite_url_for_gitlab(raw_url)
                artifacts[#artifacts + 1] = {
                  name = name,
                  url = download_url,
                  file_name = legacy and name or artifact_file_name(name, raw_url, link_mime(link)),
                  -- Keep the MIME type the classification used; link_type
                  -- ("package", "other", ...) is not a MIME type.
                  content_type = link_mime(link),
                  checksum_url = checksums.find_checksum_url(checksum_entries, name),
                }
              end
            end
          end
        end
        if not legacy and non_empty_string(release.description) then
          for label, target in
            string.gmatch(release.description, "%[([^%]]+)%]%((/uploads/[^%)]+)%)")
          do
            local raw_url = rewrite_gitlab_upload_url(target, release.project_id, web_base_url)
            local name = non_empty_string(label) or file_name_from_url(raw_url)
            if asset_matches(name, options.asset_filter, raw_url, nil) then
              local download_url = options.skip_asset_mirror and raw_url
                or rewrite_url_for_gitlab(raw_url)
              artifacts[#artifacts + 1] = {
                name = name,
                url = download_url,
                file_name = artifact_file_name(name, raw_url, nil),
                checksum_url = checksums.find_checksum_url(checksum_entries, name),
              }
            end
          end
        end
        -- Old UpgradeAll also collected links written in the release notes
        -- (absolute and /uploads/ links), even when asset links exist.
        -- Deduplicated against the release assets; include/exclude still apply.
        if legacy and non_empty_string(release.description) then
          for _, artifact in ipairs(legacy_markdown_link_artifacts(release.description, release.project_id, web_base_url)) do
            artifacts[#artifacts + 1] = artifact
          end
          local checksum_refs = {}
          for _, artifact in ipairs(artifacts) do
            checksum_refs[#checksum_refs + 1] = { name = artifact.name, url = artifact.url }
          end
          for _, artifact in ipairs(artifacts) do
            if artifact.sha256 == nil and artifact.checksum_url == nil then
              artifact.checksum_url = checksums.find_checksum_url(checksum_refs, artifact.name)
            end
          end
        elseif not legacy and non_empty_string(release.description) then
          local before = #artifacts
          release_assets.append_changelog_links(artifacts, release.description, {
            resolve = function(url)
              local raw_url = rewrite_gitlab_upload_url(url, release.project_id, web_base_url)
              if options.skip_asset_mirror then
                return raw_url
              end
              return rewrite_url_for_gitlab(raw_url)
            end,
            skip = function(name, url)
              return not asset_matches(name, options.asset_filter, url, nil)
            end,
          })
          for i = before + 1, #artifacts do
            artifacts[i].checksum_url =
              checksums.find_checksum_url(checksum_entries, artifacts[i].name)
          end
        end
        if not legacy then
          artifacts = release_assets.order_apk_first(artifacts)
          if options.asset_filter.apk_only then
            release_assets.mark_non_apk_manual_only(artifacts)
          end
        end
        if #artifacts > 0 then
          candidates[#candidates + 1] = {
            version = version,
            changelog = release.description,
            source = "gitlab",
            artifacts = artifacts,
          }
        end
      end
    end
  end

  return candidates, eligible_count
end

local function normalize_gitlab_releases(body)
  local decoded = getter.json.decode(body)
  if type(decoded) ~= "table" then
    error("GitLab releases response must be a JSON array")
  end
  local releases = {}
  for _, release in ipairs(decoded) do
    if type(release) == "table" then
      local links = {}
      if type(release.assets) == "table" and type(release.assets.links) == "table" then
        for _, link in ipairs(release.assets.links) do
          if type(link) == "table" then
            links[#links + 1] = {
              name = link.name,
              url = link.url,
              link_type = link.link_type,
              content_type = link.content_type,
              mime_type = link.mime_type,
            }
          end
        end
      end
      releases[#releases + 1] = {
        name = release.name,
        tag_name = release.tag_name,
        description = release.description,
        upcoming_release = release.upcoming_release == true,
        project_id = release.project_id,
        assets = { links = links },
      }
    end
  end
  return releases
end

function gitlab_releases.release_candidates(spec)
  if type(spec) ~= "table" then
    error("gitlab_releases.release_candidates expects a table")
  end

  local owner = require_string(spec, "owner")
  local repo = require_string(spec, "repo")
  local is_private = spec.private == true or spec.visibility == "private"

  local provider_cfg = type(getter) == "table"
      and type(getter.provider) == "table"
      and type(getter.provider.gitlab) == "table"
      and getter.provider.gitlab
    or {}

  local endpoint_id = non_empty_string(spec.endpoint_id) or "gitlab"
  if non_empty_string(spec.endpoint_id) and spec.endpoint_id ~= "gitlab" then
    error("GitLab release provider host endpoint_id '" .. spec.endpoint_id .. "' is not installed")
  end

  local spec_host_url = nil
  if non_empty_string(spec.host) then
    local h = trim_trailing_slash(spec.host)
    spec_host_url = string.match(h, "^https?://") and h or ("https://" .. h)
  end

  local web_base_url = trim_trailing_slash(
    non_empty_string(spec.web_base_url)
      or spec_host_url
      or non_empty_string(provider_cfg.web_base_url)
      or DEFAULT_WEB_BASE_URL
  )
  local api_base_url = trim_trailing_slash(
    non_empty_string(spec.api_base_url)
      or (spec_host_url ~= nil and (spec_host_url .. "/api/v4") or nil)
      or non_empty_string(provider_cfg.api_base_url)
      or DEFAULT_API_BASE_URL
  )

  if
    not non_empty_string(spec.web_base_url)
    and spec_host_url == nil
    and not non_empty_string(provider_cfg.web_base_url)
    and non_empty_string(spec.api_base_url)
  then
    web_base_url = string.match(api_base_url, "^(.*)/api/v4$") or api_base_url
  end
  if
    not non_empty_string(spec.api_base_url)
    and spec_host_url == nil
    and not non_empty_string(provider_cfg.api_base_url)
    and non_empty_string(spec.web_base_url)
  then
    api_base_url = web_base_url .. "/api/v4"
  end

  -- A self-hosted GitLab instance explicitly selected by the package is that
  -- package's origin, not a mirror. Use host-scoped PAT for self-hosted origins.
  local self_hosted = non_empty_string(spec.api_base_url) ~= nil
    or non_empty_string(spec.web_base_url) ~= nil
    or spec_host_url ~= nil
  local secret_ref = "gitlab.private_token"
  if self_hosted and not is_official_or_loopback_gitlab_url(api_base_url) then
    local host = string.match(string.lower(api_base_url), "^https?://([^/:?#]+)")
    if non_empty_string(host) then
      if
        type(getter) == "table"
        and type(getter.secrets) == "table"
        and type(getter.secrets.host_ref) == "function"
      then
        secret_ref = getter.secrets.host_ref("gitlab", host, "private_token") or secret_ref
      else
        local seg = "h_" .. string.gsub(string.gsub(host, "%.", "__"), "[^a-z0-9_]", "_")
        secret_ref = "gitlab.host." .. seg .. ".private_token"
      end
    end
  end
  local has_token = has_secret(secret_ref)
  local skip_api_mirror = has_token or is_private
  if skip_api_mirror then
    if not self_hosted and not is_official_or_loopback_gitlab_url(api_base_url) then
      api_base_url = DEFAULT_API_BASE_URL
    end
    local reason = is_private and "private repository" or "gitlab.private_token configured"
    log_info(
      "skipping mirror/URL rewrite for GitLab API request "
        .. owner
        .. "/"
        .. repo
        .. " ("
        .. reason
        .. ")"
    )
  end

  local asset_spec = type(spec.asset) == "table" and spec.asset or {}
  local asset_filter = {
    include = non_empty_string(asset_spec.include),
    exclude = non_empty_string(asset_spec.exclude),
    apk_only = spec.apk_only == true,
  }

  local cache_key = "gitlab:"
    .. GITLAB_RELEASES_CACHE_VERSION
    .. ":releases:"
    .. api_base_url
    .. "/"
    .. owner
    .. "/"
    .. repo
  local raw_api_url = api_base_url
    .. "/projects/"
    .. encode_project_path(owner, repo)
    .. "/releases"
  local request_url = skip_api_mirror and raw_api_url or rewrite_url_for_gitlab(raw_api_url)

  local fetched = http_cache.fetch_json({
    cache_key = cache_key,
    provider = "gitlab",
    url = request_url,
    headers = {
      ["Accept"] = "application/json",
      ["User-Agent"] = "UpgradeAll-getter",
    },
    auth_secret = secret_ref,
    permission_id = "gitlab",
    use_builtin_http = skip_api_mirror,
    check_permission = true,
    parse = normalize_gitlab_releases,
    report_error = function(http_res, err_msg, has_stale)
      if type(getter.provider) == "table" and type(getter.provider.report_error) == "function" then
        local status = type(http_res) == "table" and http_res.status or nil
        local message = err_msg
        if status ~= nil then
          message = "GitLab releases request failed: http status: " .. tostring(status)
        end
        return getter.provider.report_error("gitlab", api_base_url, status, message, has_stale, nil)
      end
      return nil
    end,
  })

  if is_private then
    log_info(
      "skipping mirror/URL rewrite for private GitLab asset downloads " .. owner .. "/" .. repo
    )
  end

  local candidates, eligible_count = build_candidates(fetched.value, web_base_url, {
    asset_filter = asset_filter,
    skip_asset_mirror = is_private,
  })

  if
    is_private
    and type(getter_builtin) == "table"
    and type(getter_builtin.url) == "table"
    and type(getter_builtin.url.require_direct_download) == "function"
  then
    for _, candidate in ipairs(candidates) do
      for _, artifact in ipairs(candidate.artifacts) do
        getter_builtin.url.require_direct_download(artifact.url)
      end
    end
  end

  local diagnostics = fetched.diagnostics or {}
  if #candidates == 0 and eligible_count > 0 then
    local msg
    if asset_filter.apk_only then
      msg = "no installable Android APK assets matched the requested GitLab release filters"
    else
      msg = "no GitLab release assets matched the requested filters"
    end
    diagnostics[#diagnostics + 1] = {
      code = "provider.gitlab.asset_not_found",
      message = msg,
      provider = "gitlab",
      owner = owner,
      repo = repo,
      cache_key = cache_key,
    }
  end

  local envelope = {
    provider = "gitlab",
    request = "releases",
    endpoint_id = endpoint_id,
    -- Match the host release_candidates envelope, which reports the resolved bases.
    api_base_url = api_base_url,
    web_base_url = web_base_url,
    owner = owner,
    repo = repo,
    cache_key = cache_key,
    source = fetched.source,
    revalidated = fetched.revalidated == true,
    candidates = #candidates > 0 and candidates or nil,
    diagnostics = diagnostics,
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

gitlab_releases.build_candidates = build_candidates

return gitlab_releases
