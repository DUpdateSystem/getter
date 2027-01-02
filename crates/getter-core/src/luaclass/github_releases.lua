-- GitHub Releases provider implemented in Lua over generic getter.http + getter.cache interfaces.
--
-- Features:
--   1. Conditional caching via luaclass.http_cache (If-None-Match / If-Modified-Since + 304 Not Modified),
--      which GitHub does not count against the 60 req/hr unauthenticated IP rate limit.
--   2. Automatic unauthenticated 403/429 rate-limit fallback:
--      fetches https://github.com/<owner>/<repo>/releases.atom to obtain release tags,
--      then fetches https://github.com/<owner>/<repo>/releases/expanded_assets/<tag>
--      to parse downloadable release assets (bypassing api.github.com's 60 req/hr limit).
--   3. PAT & private-repo mirror-skip policy:
--      - Authenticated requests (github.pat) and private repos NEVER apply mirror/URL rewrite
--        (always target the official GitHub origin directly; logged at info level only).
--      - Public repos' unauthenticated asset downloads still allow configured mirror rewrites.

local checksums = require("luaclass.checksums")
local release_assets = require("luaclass.release_assets")
local http_cache = require("luaclass.http_cache")

local github_releases = {}

local DEFAULT_API_BASE_URL = "https://api.github.com"
local DEFAULT_WEB_BASE_URL = "https://github.com"
local GITHUB_RELEASES_CACHE_VERSION = "github-releases-v1"
local MAX_ATOM_FALLBACK_RELEASES = 5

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
    error("github_releases requires non-empty string field '" .. field .. "'")
  end
  return v
end

local function log_info(message)
  if type(getter) == "table"
      and type(getter.log) == "table"
      and type(getter.log.info) == "function" then
    getter.log.info("getter::provider::github", message)
  end
end

local function has_secret(secret_ref)
  if type(getter_builtin) == "table"
      and type(getter_builtin.secrets) == "table"
      and type(getter_builtin.secrets.has) == "function" then
    return getter_builtin.secrets.has(secret_ref) == true
  end
  if type(getter) == "table"
      and type(getter.secrets) == "table"
      and type(getter.secrets.has) == "function" then
    return getter.secrets.has(secret_ref) == true
  end
  return false
end

local function is_official_or_loopback_github_url(url)
  if type(url) ~= "string" or string.find(url, "\\", 1, true) then
    return false
  end
  local lower = string.lower(url)
  local scheme, authority = string.match(lower, "^(https?)://([^/?#]+)")
  if scheme == nil or authority == nil or string.find(authority, "@", 1, true) then
    return false
  end
  if scheme == "https"
      and (authority == "api.github.com"
        or authority == "api.github.com:443"
        or authority == "github.com"
        or authority == "github.com:443") then
    return true
  end
  local host = authority
  if string.match(authority, "^%[::1%]") then
    host = "[::1]"
  else
    host = string.match(authority, "^([^:]+)") or authority
  end
  if host == "localhost" or host == "[::1]" then
    return true
  end
  local a, b, c, d = string.match(host, "^(%d+)%.([%d]+)%.([%d]+)%.([%d]+)$")
  if a == "127" and tonumber(b) <= 255 and tonumber(c) <= 255 and tonumber(d) <= 255 then
    return true
  end
  return false
end

local function url_decode(s)
  return (string.gsub(s, "%%(%x%x)", function(hex)
    return string.char(tonumber(hex, 16))
  end))
end

local function url_encode_segment(s)
  return (string.gsub(s, "([^%w%-_%.~])", function(c)
    return string.format("%%%02X", string.byte(c))
  end))
end

local function unescape_xml(s)
  if type(s) ~= "string" then
    return ""
  end
  s = string.gsub(s, "&lt;", "<")
  s = string.gsub(s, "&gt;", ">")
  s = string.gsub(s, "&quot;", '"')
  s = string.gsub(s, "&#39;", "'")
  s = string.gsub(s, "&apos;", "'")
  s = string.gsub(s, "&amp;", "&")
  return s
end

local function strip_html_tags(s)
  if type(s) ~= "string" then
    return ""
  end
  local text = string.gsub(s, "<br%s*/?>", "\n")
  text = string.gsub(text, "</p>", "\n")
  text = string.gsub(text, "</li>", "\n")
  text = string.gsub(text, "<[^>]+>", "")
  text = string.gsub(text, "\n\n+", "\n\n")
  text = string.gsub(text, "^%s+", "")
  text = string.gsub(text, "%s+$", "")
  return text
end

local function build_cache_key(api_base_url, owner, repo)
  local digest = api_base_url
  if type(getter) == "table"
      and type(getter.hash) == "table"
      and type(getter.hash.sha512) == "function" then
    digest = getter.hash.sha512(api_base_url)
  end
  return "github:" .. GITHUB_RELEASES_CACHE_VERSION .. ":releases:" .. digest .. ":" .. owner .. "/" .. repo
end

local function is_rate_limited(http_res)
  if type(http_res) ~= "table" then
    return false
  end
  local status = http_res.status
  if status ~= 403 and status ~= 429 then
    return false
  end
  local headers = type(http_res.headers) == "table" and http_res.headers or {}
  if headers["x-ratelimit-remaining"] == "0" then
    return true
  end
  if non_empty_string(headers["retry-after"]) ~= nil then
    return true
  end
  if status == 429 then
    return true
  end
  if type(http_res.body) == "string" then
    local lower = string.lower(http_res.body)
    if string.find(lower, "rate limit", 1, true) ~= nil
        or string.find(lower, "secondary rate limit", 1, true) ~= nil then
      return true
    end
  end
  return false
end

local function parse_releases_atom(xml)
  local entries = {}
  if type(xml) ~= "string" then
    return entries
  end
  for entry_block in string.gmatch(xml, "<entry[^>]*>(.-)</entry>") do
    local tag_name = nil
    for href in string.gmatch(entry_block, '<link[^>]+href="([^"]+)"') do
      local matched_tag = string.match(href, "/releases/tag/([^\"&<]+)$")
      if matched_tag ~= nil and matched_tag ~= "" then
        tag_name = url_decode(matched_tag)
        break
      end
    end
    if tag_name == nil then
      local id_text = string.match(entry_block, "<id>([^<]+)</id>")
      if id_text ~= nil then
        local tail = string.match(id_text, "/([^/]+)$")
        if tail ~= nil and tail ~= "" then
          tag_name = url_decode(tail)
        end
      end
    end
    if tag_name ~= nil and tag_name ~= "" then
      local title = string.match(entry_block, "<title[^>]*>(.-)</title>")
      local updated = string.match(entry_block, "<updated>([^<]+)</updated>")
      local content = string.match(entry_block, "<content[^>]*>(.-)</content>")
      local body = nil
      if content ~= nil and content ~= "" then
        body = strip_html_tags(unescape_xml(content))
      end
      entries[#entries + 1] = {
        tag_name = tag_name,
        name = title and unescape_xml(title) or tag_name,
        body = body,
        draft = false,
        prerelease = false,
        published_at = updated,
        assets = {},
      }
    end
  end
  return entries
end

local function parse_expanded_assets(html, web_base_url)
  local assets = {}
  local seen = {}
  if type(html) ~= "string" then
    return assets
  end

  local function add_asset(href, digest)
    if not non_empty_string(href) then
      return
    end
    local clean_href = unescape_xml(href)
    local full_url
    if string.match(clean_href, "^https?://") then
      full_url = clean_href
    elseif string.sub(clean_href, 1, 1) == "/" then
      full_url = web_base_url .. clean_href
    else
      full_url = web_base_url .. "/" .. clean_href
    end
    if seen[full_url] then
      return
    end
    local raw_name = string.match(clean_href, "/releases/download/[^/]+/([^?#]+)$")
    if not non_empty_string(raw_name) then
      return
    end
    local name = url_decode(raw_name)
    seen[full_url] = true
    assets[#assets + 1] = {
      name = name,
      browser_download_url = full_url,
      digest = digest,
    }
  end

  local found_li = false
  for li_block in string.gmatch(html, "<li[^>]*>(.-)</li>") do
    local href = string.match(li_block, '<a[^>]+href="([^"]*/releases/download/[^"]+)"')
    if href ~= nil then
      found_li = true
      local sha = string.match(li_block, "(sha256:[0-9a-fA-F]+)")
      if sha ~= nil and #sha ~= 71 then
        sha = nil
      end
      add_asset(href, sha)
    end
  end

  if not found_li then
    for href in string.gmatch(html, '<a[^>]+href="([^"]*/releases/download/[^"]+)"') do
      add_asset(href, nil)
    end
  end

  return assets
end

local function fetch_atom_fallback(owner, repo, web_base_url)
  local atom_url = web_base_url .. "/" .. owner .. "/" .. repo .. "/releases.atom"
  local atom_ok, atom_res = pcall(getter.http.get, {
    url = atom_url,
    headers = {
      ["Accept"] = "application/atom+xml, application/xml, text/xml",
      ["User-Agent"] = "UpgradeAll-getter",
    },
    permission_id = "github",
  })
  if not atom_ok or type(atom_res) ~= "table" or atom_res.status < 200 or atom_res.status >= 300 then
    return nil
  end

  local entries = parse_releases_atom(atom_res.body)
  if #entries == 0 then
    return nil
  end

  local releases = {}
  local extra_raw_bodies = {}
  local limit = math.min(#entries, MAX_ATOM_FALLBACK_RELEASES)
  for i = 1, limit do
    local entry = entries[i]
    local encoded_tag = url_encode_segment(entry.tag_name)
    local assets_url = web_base_url .. "/" .. owner .. "/" .. repo .. "/releases/expanded_assets/" .. encoded_tag
    local assets_ok, assets_res = pcall(getter.http.get, {
      url = assets_url,
      headers = {
        ["Accept"] = "text/html, application/xhtml+xml",
        ["User-Agent"] = "UpgradeAll-getter",
      },
      permission_id = "github",
    })
    if assets_ok and type(assets_res) == "table" and assets_res.status >= 200 and assets_res.status < 300 then
      entry.assets = parse_expanded_assets(assets_res.body, web_base_url)
      extra_raw_bodies[#extra_raw_bodies + 1] = assets_res.body
    else
      -- Do not replace a good cache with incomplete fallback data.
      return nil
    end
    releases[#releases + 1] = entry
  end

  return {
    value = releases,
    raw_body = atom_res.body,
    extra_raw_bodies = extra_raw_bodies,
    diagnostics = {
      {
        code = "provider.github.rate_limit_atom_fallback",
        message = "GitHub API rate-limited; fetched releases via releases.atom and expanded_assets fallback",
        provider = "github",
      },
    },
  }
end

local function normalize_releases(body)
  local decoded = getter.json.decode(body)
  if type(decoded) ~= "table" then
    error("GitHub releases response must be a JSON array")
  end
  local releases = {}
  for _, release in ipairs(decoded) do
    if type(release) ~= "table" or type(release.tag_name) ~= "string" then
      error("GitHub release is missing tag_name")
    end
    local assets = {}
    if type(release.assets) == "table" then
      for _, asset in ipairs(release.assets) do
        if type(asset) == "table" then
          assets[#assets + 1] = {
            name = asset.name,
            browser_download_url = asset.browser_download_url,
            label = asset.label,
            content_type = asset.content_type,
            size = asset.size,
            digest = asset.digest,
          }
        end
      end
    end
    releases[#releases + 1] = {
      tag_name = release.tag_name,
      name = release.name,
      body = release.body,
      draft = release.draft == true,
      prerelease = release.prerelease == true,
      published_at = release.published_at,
      assets = assets,
    }
  end
  return releases
end

local function is_apk_filename(name)
  return release_assets.is_apk_filename(name)
end

local function is_apk_asset(asset)
  return release_assets.is_apk(asset)
end

local function regex_matches(pattern, text)
  if type(getter) == "table"
      and type(getter.regex) == "table"
      and type(getter.regex.is_match) == "function" then
    return getter.regex.is_match(pattern, text)
  end
  return string.find(text, pattern) ~= nil
end

local function asset_matches(asset, filter)
  local name = asset.name
  if not non_empty_string(name) then
    return false
  end
  if non_empty_string(filter.include) then
    if not regex_matches(filter.include, name) then
      return false
    end
  end
  -- ABI priorities only order the automatic choice (select_android_artifacts);
  -- assets outside them stay available for manual selection.
  if non_empty_string(filter.exclude) then
    if regex_matches(filter.exclude, name) then
      return false
    end
  end
  return true
end

-- Shared Android ABI aliases & detection live in luaclass.release_assets.
local ANDROID_ABI_KEYS = release_assets.ANDROID_ABI_KEYS
local ANDROID_COMPATIBLE_ARCH = release_assets.ANDROID_COMPATIBLE_ARCH
local normalize_android_arch = release_assets.normalize_android_arch
local detect_android_abis = release_assets.detect_android_abis

-- Select the best APK group of one release:
-- primary ABI, then universal APK, then compatible 32-bit ABI.
-- Returns the chosen APK group first, then every other artifact of the
-- release (other ABIs, non-APK files) so they stay available for manual
-- selection. Automatic selection only uses identified APKs.
local function with_remaining(chosen, artifacts)
  local kept = {}
  for _, artifact in ipairs(chosen) do
    kept[artifact] = true
  end
  local result = {}
  for _, artifact in ipairs(chosen) do
    result[#result + 1] = artifact
  end
  for _, artifact in ipairs(artifacts) do
    if not kept[artifact] then
      -- Not part of the automatic choice: keep it for manual selection only.
      artifact.manual_only = true
      result[#result + 1] = artifact
    end
  end
  return result
end

local function select_android_artifacts(artifacts, filter)
  local selection = filter.android
  if selection == nil then
    artifacts = release_assets.order_apk_first(artifacts)
    if filter.apk_only then
      release_assets.mark_non_apk_manual_only(artifacts)
    end
    return artifacts
  end
  local apks = {}
  for _, artifact in ipairs(artifacts) do
    if is_apk_asset({ name = artifact.name, content_type = artifact.content_type, browser_download_url = artifact.url }) then
      apks[#apks + 1] = artifact
    end
  end

  if selection.priorities ~= nil then
    for _, pattern in ipairs(selection.priorities) do
      local matched = {}
      for _, artifact in ipairs(apks) do
        if regex_matches(pattern, artifact.name) then
          matched[#matched + 1] = artifact
        end
      end
      if #matched > 0 then
        return with_remaining(matched, artifacts)
      end
    end
    return with_remaining({}, artifacts)
  end

  local arch = normalize_android_arch(selection.arch)
  local compatible = ANDROID_COMPATIBLE_ARCH[arch]
  local groups = { {}, {}, {} }
  for _, apk in ipairs(apks) do
    local abis = detect_android_abis(apk.name)
    if next(abis) == nil then
      groups[2][#groups[2] + 1] = apk
    elseif arch ~= nil and abis[arch] then
      groups[1][#groups[1] + 1] = apk
    elseif compatible ~= nil and abis[compatible] then
      groups[3][#groups[3] + 1] = apk
    end
  end
  for _, group in ipairs(groups) do
    if #group > 0 then
      return with_remaining(group, artifacts)
    end
  end
  return with_remaining({}, artifacts)
end

local function validate_tag_filter(filter)
  if type(filter) ~= "table" then
    return
  end
  if non_empty_string(filter.tag_include) then
    local ok, err = pcall(regex_matches, filter.tag_include, "")
    if not ok then
      error("invalid tag_include regex '" .. filter.tag_include .. "': " .. tostring(err))
    end
  end
  if non_empty_string(filter.tag_exclude) then
    local ok, err = pcall(regex_matches, filter.tag_exclude, "")
    if not ok then
      error("invalid tag_exclude regex '" .. filter.tag_exclude .. "': " .. tostring(err))
    end
  end
end

-- Apply optional tag_include / tag_exclude / tag_prefix rules to a raw release tag.
-- Returns the normalized version string, or nil when the tag should be skipped.
local function apply_tag_filter(tag_name, filter)
  if not non_empty_string(tag_name) then
    return nil
  end
  if type(filter) ~= "table" then
    return tag_name
  end
  if non_empty_string(filter.tag_include) then
    if not regex_matches(filter.tag_include, tag_name) then
      return nil
    end
  end
  if non_empty_string(filter.tag_exclude) then
    if regex_matches(filter.tag_exclude, tag_name) then
      return nil
    end
  end
  local prefix = filter.tag_prefix
  if type(prefix) == "string" and prefix ~= "" then
    if string.sub(tag_name, 1, #prefix) ~= prefix then
      return nil
    end
    local rest = string.sub(tag_name, #prefix + 1)
    if rest == "" then
      return nil
    end
    return rest
  end
  return tag_name
end

local function build_candidates(releases, options)
  options = options or {}
  local tag_filter = {
    tag_prefix = options.tag_prefix,
    tag_include = options.tag_include,
    tag_exclude = options.tag_exclude,
  }
  validate_tag_filter(tag_filter)
  local candidates = {}
  local eligible_count = 0
  if type(releases) ~= "table" then
    return candidates, eligible_count
  end

  for _, release in ipairs(releases) do
    if type(release) == "table" and not release.draft then
      local version = apply_tag_filter(release.tag_name, tag_filter)
      if version ~= nil and (options.include_prereleases or not release.prerelease) then
        eligible_count = eligible_count + 1
        local artifacts = {}
        local checksum_entries = {}
        if type(release.assets) == "table" then
          for _, asset in ipairs(release.assets) do
            if type(asset) == "table"
                and non_empty_string(asset.name)
                and non_empty_string(asset.browser_download_url) then
              checksum_entries[#checksum_entries + 1] = {
                name = asset.name,
                url = asset.browser_download_url,
              }
            end
          end
          for _, asset in ipairs(release.assets) do
            if type(asset) == "table"
                and non_empty_string(asset.browser_download_url)
                and asset_matches(asset, options.asset_filter) then
              local download_url = asset.browser_download_url
              local sha256 = nil
              if type(asset.digest) == "string" then
                local hex = string.match(asset.digest, "^sha256:([0-9a-fA-F]+)$")
                if hex ~= nil and #hex == 64 then
                  sha256 = string.lower(hex)
                end
              end
              local checksum_url = nil
              if sha256 == nil then
                checksum_url = checksums.find_checksum_url(checksum_entries, asset.name)
              end
              artifacts[#artifacts + 1] = {
                name = asset.name,
                url = download_url,
                file_name = asset.name,
                content_type = asset.content_type,
                size = asset.size,
                sha256 = sha256,
                checksum_url = checksum_url,
              }
            end
          end
        end
        if options.legacy_host_builder then
          -- Legacy github.releases / github autogen: release assets only, and
          -- APK-first ordering only when apk_only is set.
          if options.asset_filter.apk_only then
            artifacts = release_assets.order_apk_first(artifacts)
            release_assets.mark_non_apk_manual_only(artifacts)
          end
        else
          release_assets.append_changelog_links(artifacts, release.body)
          artifacts = select_android_artifacts(artifacts, options.asset_filter)
        end
        if #artifacts > 0 and non_empty_string(version) then
          local candidate = {
            version = version,
            changelog = release.body,
            source = "github",
            artifacts = artifacts,
          }
          if release.prerelease then
            candidate.channel = "prerelease"
          end
          candidates[#candidates + 1] = candidate
        end
      end
    end
  end

  return candidates, eligible_count
end

function github_releases.release_candidates(spec)
  if type(spec) ~= "table" then
    error("github_releases.release_candidates expects a table")
  end

  local owner = require_string(spec, "owner")
  local repo = require_string(spec, "repo")
  local is_private = spec.private == true or spec.visibility == "private"
  local has_pat = has_secret("github.pat")
  local skip_api_mirror = has_pat or is_private

  local provider_cfg = type(getter) == "table"
      and type(getter.provider) == "table"
      and type(getter.provider.github) == "table"
      and getter.provider.github or {}

  local endpoint_id = non_empty_string(spec.endpoint_id)
      or non_empty_string(provider_cfg.endpoint_id)
      or "github"
  if non_empty_string(spec.endpoint_id)
      and non_empty_string(provider_cfg.endpoint_id)
      and spec.endpoint_id ~= provider_cfg.endpoint_id then
    error("GitHub release provider host endpoint_id '" .. spec.endpoint_id .. "' is not installed")
  end

  local api_base_url = trim_trailing_slash(
    non_empty_string(spec.api_base_url)
      or non_empty_string(provider_cfg.api_base_url)
      or DEFAULT_API_BASE_URL
  )
  local web_base_url = trim_trailing_slash(
    non_empty_string(spec.web_base_url)
      or non_empty_string(provider_cfg.web_base_url)
      or DEFAULT_WEB_BASE_URL
  )

  if skip_api_mirror then
    if not is_official_or_loopback_github_url(api_base_url) then
      api_base_url = DEFAULT_API_BASE_URL
    end
    local reason = is_private and "private repository" or "github.pat configured"
    log_info("skipping mirror/URL rewrite for GitHub API request " .. owner .. "/" .. repo .. " (" .. reason .. ")")
  end

  local include_prereleases = spec.include_prereleases
  if include_prereleases == nil then
    include_prereleases = provider_cfg.default_include_prereleases == true
  end

  local asset_spec = type(spec.asset) == "table" and spec.asset or {}
  local asset_filter = {
    include = non_empty_string(asset_spec.include),
    exclude = non_empty_string(asset_spec.exclude),
    apk_only = spec.apk_only == true,
    android = type(spec.android_selection) == "table" and spec.android_selection or nil,
  }

  local cache_key = build_cache_key(api_base_url, owner, repo)
  local request_url = api_base_url .. "/repos/" .. owner .. "/" .. repo .. "/releases"

  local fetched = http_cache.fetch_json({
    cache_key = cache_key,
    provider = "github",
    url = request_url,
    headers = {
      ["Accept"] = "application/vnd.github+json",
      ["X-GitHub-Api-Version"] = "2022-11-28",
      ["User-Agent"] = "UpgradeAll-getter",
    },
    auth_secret = "github.pat",
    permission_id = "github",
    skip_mirror = skip_api_mirror,
    use_builtin_http = skip_api_mirror,
    check_permission = true,
    parse = normalize_releases,
    report_error = function(http_res, err_msg, has_stale)
      if is_rate_limited(http_res)
          and type(getter.provider) == "table"
          and type(getter.provider.report_error) == "function" then
        local headers = type(http_res.headers) == "table" and http_res.headers or {}
        local retry = tonumber(headers["retry-after"])
        if retry ~= nil and (retry < 0 or retry ~= math.floor(retry)) then
          retry = nil
        end
        return getter.provider.report_error(
          "github",
          api_base_url,
          http_res.status,
          "GitHub API rate limit exceeded (HTTP " .. tostring(http_res.status) .. ")",
          has_stale,
          retry
        )
      end
      return nil
    end,
    on_error = function(http_res, _err_msg, _cached)
      if is_rate_limited(http_res) and not http_res.authenticated and not is_private then
        local fb = fetch_atom_fallback(owner, repo, web_base_url)
        if fb ~= nil then
          return fb
        end
      end
      if is_rate_limited(http_res) then
        return nil, {
          {
            code = "provider.github.rate_limited",
            message = "GitHub API rate limit exceeded (HTTP " .. tostring(http_res.status) .. ")",
            provider = "github",
            cache_key = cache_key,
            stale_cache = true,
          },
        }
      end
      return nil
    end,
  })

  if is_private then
    log_info("skipping mirror/URL rewrite for private GitHub asset downloads " .. owner .. "/" .. repo)
  end

  local candidates, eligible_count = build_candidates(fetched.value, {
    include_prereleases = include_prereleases,
    asset_filter = asset_filter,
    tag_prefix = spec.tag_prefix,
    tag_include = spec.tag_include,
    tag_exclude = spec.tag_exclude,
  })

  if is_private then
    if type(getter.url) == "table" and type(getter.url.require_direct_download) == "function" then
      for _, candidate in ipairs(candidates) do
        for _, artifact in ipairs(candidate.artifacts) do
          getter_builtin.url.require_direct_download(artifact.url)
        end
      end
    end
  end

  local diagnostics = fetched.diagnostics or {}
  if #candidates == 0 and eligible_count > 0 then
    local msg
    if asset_filter.apk_only then
      msg = "no installable Android APK assets matched the requested GitHub release filters"
    else
      msg = "no GitHub release assets matched the requested filters"
    end
    diagnostics[#diagnostics + 1] = {
      code = "provider.github.asset_not_found",
      message = msg,
      provider = "github",
      owner = owner,
      repo = repo,
      cache_key = cache_key,
    }
  end

  local envelope = {
    provider = "github",
    request = "releases",
    endpoint_id = endpoint_id,
    owner = owner,
    repo = repo,
    cache_key = cache_key,
    source = fetched.source,
    revalidated = fetched.revalidated == true,
    fallback = fetched.fallback == true,
    candidates = #candidates > 0 and candidates or nil,
    diagnostics = diagnostics,
  }

  if type(getter) == "table"
      and type(getter.provider) == "table"
      and type(getter.provider.record_call) == "function" then
    getter.provider.record_call(envelope)
  end

  return envelope
end


local function live_http_available()
  return type(getter) == "table"
      and type(getter.http) == "table"
      and type(getter.http.get) == "function"
      and type(getter.cache) == "table"
      and type(getter.cache.get) == "function"
end

local function host_release_candidates()
  if type(getter) == "table"
      and type(getter.provider) == "table"
      and type(getter.provider.github) == "table"
      and type(getter.provider.github.release_candidates) == "function" then
    return getter.provider.github.release_candidates
  end
  if type(getter_builtin) == "table"
      and type(getter_builtin.provider) == "table"
      and type(getter_builtin.provider.github) == "table"
      and type(getter_builtin.provider.github.release_candidates) == "function" then
    return getter_builtin.provider.github.release_candidates
  end
  return nil
end

-- Platform/arch asset pattern from spec.assets.
-- spec.assets maps getter.platform (linux, macos, windows, ...) to either a
-- pattern string or a table keyed by getter.arch (x86_64, aarch64, ...).
-- A table may also set "any" as the fallback for architectures not listed.
-- Resolve a platform asset table across optional libc (gnu/musl),
-- architecture (x86_64/aarch64/...), and CPU tier (modern/baseline) levels.
-- Fallback safety:
--   - glibc Linux may fall back to static musl if no gnu entry exists;
--     musl Linux never falls back to gnu.
--   - modern (AVX2) x86_64 may fall back to baseline;
--     baseline never falls back to modern.
local function resolve_platform_node(node, arch, libc, cpu_variant)
  if type(node) == "string" then
    return node ~= "" and node or nil
  end
  if type(node) ~= "table" then
    return nil
  end
  if node.gnu ~= nil or node.musl ~= nil then
    local order = {}
    if libc == "musl" then
      if node.musl ~= nil then order[#order + 1] = node.musl end
      if node.any ~= nil then order[#order + 1] = node.any end
    else
      if node.gnu ~= nil then order[#order + 1] = node.gnu end
      if node.musl ~= nil then order[#order + 1] = node.musl end
      if node.any ~= nil then order[#order + 1] = node.any end
    end
    for _, branch in ipairs(order) do
      local resolved = resolve_platform_node(branch, arch, nil, cpu_variant)
      if resolved ~= nil then
        return resolved
      end
    end
    return nil
  end
  if node.modern ~= nil or node.baseline ~= nil then
    local order = {}
    if cpu_variant == "modern" then
      if node.modern ~= nil then order[#order + 1] = node.modern end
      if node.baseline ~= nil then order[#order + 1] = node.baseline end
      if node.any ~= nil then order[#order + 1] = node.any end
    else
      if node.baseline ~= nil then order[#order + 1] = node.baseline end
      if node.any ~= nil then order[#order + 1] = node.any end
    end
    for _, branch in ipairs(order) do
      local resolved = resolve_platform_node(branch, arch, libc, nil)
      if resolved ~= nil then
        return resolved
      end
    end
    return nil
  end
  local order = {}
  if arch ~= nil and node[arch] ~= nil then
    order[#order + 1] = node[arch]
  end
  if node.any ~= nil then
    order[#order + 1] = node.any
  end
  for _, branch in ipairs(order) do
    local resolved = resolve_platform_node(branch, nil, libc, cpu_variant)
    if resolved ~= nil then
      return resolved
    end
  end
  return nil
end

local function platform_asset_pattern(assets)
  if type(assets) ~= "table" then
    return nil, false
  end
  local platform = type(getter) == "table" and getter.platform or nil
  local arch = type(getter) == "table" and getter.arch or nil
  local libc = type(getter) == "table" and getter.libc or nil
  local cpu_variant = type(getter) == "table" and getter.cpu_variant or nil
  local entry = platform ~= nil and assets[platform] or nil
  local pattern = resolve_platform_node(entry, arch, libc, cpu_variant)
  if type(pattern) == "string" and pattern ~= "" then
    return pattern, true
  end
  return nil, true
end

local function android_asset_selection(assets)
  if type(assets) ~= "table" or type(getter) ~= "table" or getter.platform ~= "android" then
    return nil
  end
  local entry = assets.android
  local arch = getter.arch
  if type(entry) == "string" and entry ~= "" then
    return { include = entry, arch = arch }
  end
  if type(entry) ~= "table" then
    return nil
  end

  local priorities = {}
  local seen = {}
  local function add(pattern)
    if non_empty_string(pattern) and not seen[pattern] then
      seen[pattern] = true
      priorities[#priorities + 1] = pattern
    end
  end
  local function add_arch(value)
    if value == nil then
      return
    end
    add(entry[value])
    local normalized = normalize_android_arch(value)
    for _, key in ipairs(ANDROID_ABI_KEYS[normalized] or {}) do
      add(entry[key])
    end
  end

  add_arch(arch)
  add(entry.universal)
  add(entry.any)
  add_arch(ANDROID_COMPATIBLE_ARCH[normalize_android_arch(arch)])
  if #priorities == 0 then
    return nil
  end

  local include = priorities[1]
  if #priorities > 1 then
    local wrapped = {}
    for i, pattern in ipairs(priorities) do
      wrapped[i] = "(?:" .. pattern .. ")"
    end
    include = table.concat(wrapped, "|")
  end
  return { include = include, priorities = priorities, arch = arch }
end

local function filter_android_candidates(candidates, selection)
  local filtered = {}
  for _, candidate in ipairs(candidates) do
    local artifacts = candidate.artifacts
    if type(artifacts) == "table" then
      artifacts = select_android_artifacts(artifacts, { android = selection })
      if #artifacts > 0 then
        candidate.artifacts = artifacts
        filtered[#filtered + 1] = candidate
      end
    else
      filtered[#filtered + 1] = candidate
    end
  end
  return filtered
end

-- Generic GitHub Releases package for desktop / CLI software and cross-platform
-- applications.
--
-- spec = {
--   name = "Strata",
--   owner = "Niko1221",
--   repo = "Strata",
--   android_package = "org.example.app", -- optional Android installed identity
--   assets = {
--     linux = { x86_64 = "^Strata-.+-linux-x86_64[.]AppImage$" },
--     android = {
--       ["arm64-v8a"] = "^App-.+-arm64-v8a[.]apk$",
--       ["armeabi-v7a"] = "^App-.+-armeabi-v7a[.]apk$",
--       x86_64 = "^App-.+-x86_64[.]apk$",
--       universal = "^App-.+-universal[.]apk$",
--     },
--   },
--   asset = { include = "...", exclude = "..." }, -- used when assets is absent
--   depends = { ">=generic/nodejs-22.19.0" },
--   include_prereleases = false,
-- }
--
-- When assets is set and the current platform/arch has no pattern, the package
-- reports no update candidates instead of offering another platform's download.
-- Android choices are evaluated separately for every release and keep only APKs.
-- A single Android pattern string lets github_releases detect APK ABIs from
-- their file names.
function github_releases.package(spec)
  if type(spec) ~= "table" then
    error("github_releases.package expects a table")
  end
  local owner = require_string(spec, "owner")
  local repo = require_string(spec, "repo")

  local installed = nil
  if spec.android_package ~= nil then
    local android_package = require_string(spec, "android_package")
    if type(getter) == "table" and getter.platform == "android" then
      installed = {
        { kind = "android_package", package_name = android_package },
      }
    end
  end

  local asset = type(spec.asset) == "table" and spec.asset or nil
  local pattern, platform_scoped = platform_asset_pattern(spec.assets)
  local android_selection = nil
  if spec.apk_only ~= false then
    android_selection = android_asset_selection(spec.assets)
  end
  if android_selection ~= nil then
    pattern = android_selection.include
  end
  if platform_scoped then
    if pattern == nil then
      return package_version({
        name = spec.name,
        source_priority = { "github" },
        depends = spec.depends,
        installed = installed,
      })
    end
    asset = { include = pattern, exclude = asset and asset.exclude or nil }
  end

  local tag_filter = {
    tag_prefix = spec.tag_prefix,
    tag_include = spec.tag_include,
    tag_exclude = spec.tag_exclude,
  }
  validate_tag_filter(tag_filter)

  local host_spec = {
    owner = owner,
    repo = repo,
    asset = asset,
    include_prereleases = spec.include_prereleases,
    tag_prefix = spec.tag_prefix,
    tag_include = spec.tag_include,
    tag_exclude = spec.tag_exclude,
    endpoint_id = spec.endpoint_id,
    private = spec.private,
    visibility = spec.visibility,
  }

  local candidates_fn
  local live = live_http_available()
  if live then
    candidates_fn = github_releases.release_candidates
    if android_selection ~= nil then
      host_spec.android_selection = android_selection
      host_spec.apk_only = true
      if android_selection.priorities ~= nil then
        -- The live provider matches each priority pattern directly.
        host_spec.asset = { exclude = asset.exclude }
      end
    end
  else
    candidates_fn = host_release_candidates()
    if android_selection ~= nil then
      host_spec.apk_only = true
    end
  end
  if candidates_fn == nil then
    error("luaclass.github_releases requires getter.http or getter.provider.github.release_candidates")
  end

  local result = candidates_fn(host_spec)
  local candidates = type(result) == "table" and result.candidates or nil
  if type(candidates) ~= "table" then
    candidates = {}
  end
  if android_selection ~= nil and not live then
    candidates = filter_android_candidates(candidates, android_selection)
  end
  if not live then
    if tag_filter.tag_prefix ~= nil or tag_filter.tag_include ~= nil or tag_filter.tag_exclude ~= nil then
      local kept_candidates = {}
      for _, candidate in ipairs(candidates) do
        local version = apply_tag_filter(candidate.version, tag_filter)
        if version ~= nil then
          candidate.version = version
          kept_candidates[#kept_candidates + 1] = candidate
        end
      end
      candidates = kept_candidates
    end
    -- Host-built candidates carry the release body as `changelog`; add APK
    -- links written there, as the live Lua path does.
    for _, candidate in ipairs(candidates) do
      if type(candidate.artifacts) == "table" then
        local names = {}
        for _, artifact in ipairs(candidate.artifacts) do
          names[artifact.name] = true
        end
        local before = #candidate.artifacts
        release_assets.append_changelog_links(candidate.artifacts, candidate.changelog)
        -- Artifact names must be unique; drop appended links that reuse a name.
        local kept = {}
        for i, artifact in ipairs(candidate.artifacts) do
          if i <= before or not names[artifact.name] then
            names[artifact.name] = true
            kept[#kept + 1] = artifact
          end
        end
        candidate.artifacts = kept
        candidate.artifacts = release_assets.order_apk_first(candidate.artifacts)
      end
    end
  end
  if type(getter_builtin) == "table" and type(getter_builtin.inspect_installer) == "function" then
    getter_builtin.inspect_installer(spec.install)
  end
  if spec.install ~= nil then
    for _, candidate in ipairs(candidates) do
      candidate.install = spec.install
    end
  end
  local package = {
    name = spec.name,
    source_priority = { "github" },
    depends = spec.depends,
    installed = installed,
  }
  -- An empty Lua table would serialize as an object, not an array.
  if #candidates > 0 then
    package.updates = candidates
  end
  return package_version(package)
end

-- Expose parsers for unit testing and reuse by other Lua scripts.
github_releases.parse_releases_atom = parse_releases_atom
github_releases.parse_expanded_assets = parse_expanded_assets
github_releases.build_candidates = build_candidates

return github_releases
