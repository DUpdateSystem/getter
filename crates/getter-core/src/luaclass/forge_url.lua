-- Built-in forge URL recognition and repository probe policy for autogen.
--
-- Ported from UpgradeAll's Dart autogen_url_parser.dart,
-- repository_existence_checker.dart and add_package_page.dart guessPackageInput,
-- so forge detection and existence-probe URLs live in getter. Rust only runs
-- this module and performs the HTTP request through getter's configured agent.

local forge_url = {}

local github_hosts = { ["github.com"] = true, ["www.github.com"] = true }
local codeberg_hosts = { ["codeberg.org"] = true, ["www.codeberg.org"] = true }
local known_gitea_hosts = {
  ["code.forgejo.org"] = true,
  ["git.disroot.org"] = true,
  ["gitea.com"] = true,
  ["www.gitea.com"] = true,
}
local gitee_hosts = { ["gitee.com"] = true, ["www.gitee.com"] = true }
local bitbucket_hosts = { ["bitbucket.org"] = true, ["www.bitbucket.org"] = true }
local sourceforge_hosts = { ["sourceforge.net"] = true, ["www.sourceforge.net"] = true }
local launchpad_hosts = { ["launchpad.net"] = true, ["www.launchpad.net"] = true }
local ourproject_hosts = { ["ourproject.org"] = true, ["www.ourproject.org"] = true }
local gitlab_reserved = {
  api = true, users = true, groups = true, explore = true,
  dashboard = true, help = true, admin = true, ["-"] = true,
}

local function trim(s)
  return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

local function has_space(s)
  return s:find("%s") ~= nil
end

local function percent_decode(s)
  return (s:gsub("%%(%x%x)", function(hex)
    return string.char(tonumber(hex, 16))
  end))
end

local function strip_git_suffix(value)
  if value:lower():sub(-4) == ".git" then
    return value:sub(1, #value - 4)
  end
  return value
end

local function valid_segment(value)
  return value ~= "" and value ~= "." and value ~= ".." and not has_space(value)
end

local function starts_with(s, prefix)
  return s:sub(1, #prefix) == prefix
end

local function is_gitea_or_forgejo_host(host)
  return known_gitea_hosts[host] == true
    or starts_with(host, "gitea.")
    or host:find(".gitea.", 1, true) ~= nil
    or starts_with(host, "forgejo.")
    or host:find(".forgejo.", 1, true) ~= nil
end

local function strip_www(host)
  if starts_with(host, "www.") then
    return host:sub(5)
  end
  return host
end

-- Minimal URL split: returns scheme, authority (without userinfo), path.
local function split_url(input)
  local scheme, rest = input:match("^([%a][%w+.-]*)://(.*)$")
  if scheme == nil then
    return nil
  end
  local authority, path = rest:match("^([^/?#]*)([^#]*)")
  path = path:match("^[^?]*") or ""
  local at = authority:match("^.*()@")
  if at ~= nil then
    authority = authority:sub(at + 1)
  end
  local host = authority
  if starts_with(host, "[") then
    host = host:match("^(%b[])") or host
  else
    host = host:match("^([^:]*)") or host
  end
  return scheme:lower(), host:lower(), path
end

local function path_segments(path)
  local segments = {}
  for raw in path:gmatch("[^/]+") do
    local segment = trim(percent_decode(raw))
    if segment ~= "" then
      segments[#segments + 1] = segment
    end
  end
  return segments
end

local function index_of(list, value)
  for i, v in ipairs(list) do
    if v == value then
      return i
    end
  end
  return nil
end

local function result(forge, owner, repository, extra)
  local out = { forge = forge, owner = owner, repository = repository }
  if extra ~= nil then
    for k, v in pairs(extra) do
      out[k] = v
    end
  end
  return out
end

local function simple_two_segment(forge, segments, extra)
  if #segments < 2 then
    return nil
  end
  local owner = segments[1]
  local repo = strip_git_suffix(segments[2])
  if not valid_segment(owner) or not valid_segment(repo) then
    return nil
  end
  return result(forge, owner, repo, extra)
end

--- Parses a forge or Git project URL. Returns nil when it is not a project.
function forge_url.parse(raw)
  if type(raw) ~= "string" then
    return nil
  end
  local trimmed = trim(raw)
  if trimmed == "" then
    return nil
  end

  local input = trimmed
  local explicit_ssh_or_git = false
  local lower_trimmed = trimmed:lower()

  local scp_user, scp_host, scp_path = input:match("^([^/:@%s]+)@([^:/%s]+):(.+)$")
  if scp_user ~= nil and not input:find("://", 1, true) then
    explicit_ssh_or_git = true
    input = "https://" .. scp_host .. "/" .. scp_path
  elseif starts_with(lower_trimmed, "ssh://") or starts_with(lower_trimmed, "git://") then
    explicit_ssh_or_git = true
    input = input:gsub("^%a+://", "https://", 1)
  elseif input:match("^%a[%w+.-]*://") == nil then
    input = "https://" .. input
  end

  local scheme, host, path = split_url(input)
  if scheme == nil or host == "" then
    return nil
  end
  if scheme ~= "http" and scheme ~= "https" then
    return nil
  end
  local segments = path_segments(path)

  if github_hosts[host] and not explicit_ssh_or_git then
    return simple_two_segment("github", segments)
  end

  if github_hosts[host] and explicit_ssh_or_git and not starts_with(lower_trimmed, "git://") then
    return simple_two_segment("github", segments)
  end

  if codeberg_hosts[host] then
    return simple_two_segment("codeberg", segments)
  end
  if gitee_hosts[host] then
    return simple_two_segment("gitee", segments)
  end
  if bitbucket_hosts[host] then
    return simple_two_segment("bitbucket", segments)
  end

  local git_marker = index_of(segments, "_git")
  if git_marker ~= nil and git_marker >= 3 and git_marker + 1 <= #segments then
    local org = segments[git_marker - 2]
    local project = segments[git_marker - 1]
    local repo = strip_git_suffix(segments[git_marker + 1])
    if valid_segment(org) and valid_segment(project) and valid_segment(repo) then
      local is_cloud = host == "dev.azure.com" or host:sub(-#".visualstudio.com") == ".visualstudio.com"
      local extra = { project = project }
      if not is_cloud then
        extra.host = host
      end
      return result("azure_devops", org, repo, extra)
    end
  end

  if sourceforge_hosts[host] then
    if #segments >= 2 and (segments[1] == "projects" or segments[1] == "p") and valid_segment(segments[2]) then
      return result("sourceforge", segments[2], segments[2])
    end
    return nil
  end

  if host == "savannah.gnu.org" or host == "savannah.nongnu.org"
      or host == "download.savannah.gnu.org" or host == "download.savannah.nongnu.org" then
    local group = host:find("nongnu", 1, true) and "nongnu" or "gnu"
    if #segments >= 2 and (segments[1] == "projects" or segments[1] == "releases") and valid_segment(segments[2]) then
      return result("savannah", group, segments[2])
    end
    return nil
  end

  if launchpad_hosts[host] then
    if #segments >= 1 and not starts_with(segments[1], "~") and valid_segment(segments[1]) then
      return result("launchpad", segments[1], segments[1])
    end
    return nil
  end

  if ourproject_hosts[host] then
    if #segments >= 2 and segments[1] == "projects" and valid_segment(segments[2]) then
      return result("ourproject", segments[2], segments[2])
    end
    return nil
  end

  if is_gitea_or_forgejo_host(host) then
    return simple_two_segment("gitea", segments, { host = strip_www(host) })
  end

  local is_gitlab = host == "gitlab.com" or host == "www.gitlab.com"
    or starts_with(host, "gitlab.") or host:find(".gitlab.", 1, true) ~= nil
  if is_gitlab then
    local project_segments = segments
    local dash = index_of(segments, "-")
    if dash ~= nil then
      project_segments = {}
      for i = 1, dash - 1 do
        project_segments[i] = segments[i]
      end
    end
    if #project_segments < 2 then
      return nil
    end
    if gitlab_reserved[project_segments[1]] then
      return nil
    end
    project_segments[#project_segments] = strip_git_suffix(project_segments[#project_segments])
    for _, segment in ipairs(project_segments) do
      if not valid_segment(segment) then
        return nil
      end
    end
    local repo = project_segments[#project_segments]
    local owner = table.concat(project_segments, "/", 1, #project_segments - 1)
    local normalized = strip_www(host)
    local extra = nil
    if normalized ~= "gitlab.com" then
      extra = { host = normalized }
    end
    return result("gitlab", owner, repo, extra)
  end

  local ends_with_git = #segments > 0 and segments[#segments]:lower():sub(-4) == ".git"
  if explicit_ssh_or_git or ends_with_git then
    if #segments == 0 then
      return nil
    end
    local repo = strip_git_suffix(segments[#segments])
    local owner = host
    if #segments >= 2 then
      owner = table.concat(segments, "/", 1, #segments - 1)
    end
    if not valid_segment(repo) then
      return nil
    end
    local git_url = trimmed
    if not (explicit_ssh_or_git or lower_trimmed:match("^https?://") ~= nil) then
      git_url = "https://" .. trimmed
    end
    return result("git", owner, repo, { host = host, git_url = git_url })
  end

  return nil
end

local unreserved = {}
for c = string.byte("a"), string.byte("z") do unreserved[c] = true end
for c = string.byte("A"), string.byte("Z") do unreserved[c] = true end
for c = string.byte("0"), string.byte("9") do unreserved[c] = true end
for _, ch in ipairs({ "-", "_", ".", "~" }) do unreserved[string.byte(ch)] = true end

-- Matches Dart Uri.encodeComponent (UTF-8 percent-encoding, uppercase hex).
local function encode_component(s)
  return (s:gsub(".", function(ch)
    local b = string.byte(ch)
    if unreserved[b] then
      return ch
    end
    return string.format("%%%02X", b)
  end))
end

-- Matches Dart Uri(pathSegments: ...) encoding: like encodeComponent, but "+".
local function encode_path_segment(s)
  return (encode_component(s):gsub("%%2B", "+"))
end

-- Matches Dart Uri.https(host, "/a/$owner/$repo"): the path string keeps "/".
local function encode_path_text(s)
  return (encode_component(s):gsub("%%2F", "/"):gsub("%%2B", "+"))
end

local function path_from_segments(segments)
  local encoded = {}
  for i, segment in ipairs(segments) do
    encoded[i] = encode_path_segment(segment)
  end
  return "/" .. table.concat(encoded, "/")
end

local function strip_trailing_slashes(s)
  return (s:gsub("/+$", ""))
end

--- Builds the existence-probe request for a forge project.
--- Returns { skip = true } for arbitrary Git, { invalid = true } for empty
--- input, or { url = ..., accept = ... }.
function forge_url.probe_request(spec)
  if type(spec) ~= "table" then
    error("forge_url.probe_request expects a table")
  end
  local forge = spec.forge
  local host_hint = type(spec.host) == "string" and spec.host or nil
  if forge == "git" then
    return { skip = true }
  end
  local owner = trim(type(spec.owner) == "string" and spec.owner or "")
  local repo = trim(type(spec.repository) == "string" and spec.repository or "")
  if owner == "" or repo == "" then
    return { invalid = true }
  end
  local accept = forge == "github" and "application/vnd.github+json" or "application/json"
  local url
  local project = trim(type(spec.project) == "string" and spec.project or "")
  if forge == "azure_devops" and project ~= "" then
    local host = trim(host_hint or "")
    url = "https://" .. (host == "" and "dev.azure.com" or host)
      .. path_from_segments({ owner, project, "_apis", "git", "repositories", repo })
      .. "?api-version=7.1"
  elseif forge == "github" then
    url = "https://api.github.com/repos/" .. encode_path_text(owner .. "/" .. repo)
  elseif forge == "codeberg" then
    url = "https://codeberg.org/api/v1/repos/" .. encode_path_text(owner .. "/" .. repo)
  elseif forge == "gitee" then
    url = "https://gitee.com" .. path_from_segments({ "api", "v5", "repos", owner, repo })
  elseif forge == "bitbucket" then
    url = "https://api.bitbucket.org" .. path_from_segments({ "2.0", "repositories", owner, repo })
  elseif forge == "azure_devops" then
    local host = trim(host_hint or "")
    url = "https://" .. (host ~= "" and host or "dev.azure.com") .. path_from_segments({ owner })
  elseif forge == "sourceforge" then
    url = "https://sourceforge.net" .. path_from_segments({ "projects", repo })
  elseif forge == "savannah" then
    url = "https://" .. (owner == "nongnu" and "savannah.nongnu.org" or "savannah.gnu.org")
      .. path_from_segments({ "projects", repo })
  elseif forge == "launchpad" then
    url = "https://launchpad.net" .. path_from_segments({ repo })
  elseif forge == "ourproject" then
    url = "https://ourproject.org" .. path_from_segments({ "projects", repo })
  elseif forge == "gitea" then
    local host = (host_hint == nil or trim(host_hint) == "") and "codeberg.org"
      or (trim(host_hint):gsub("^https?://", ""))
    host = strip_trailing_slashes(host)
    url = "https://" .. host .. "/api/v1/repos/" .. encode_path_text(owner .. "/" .. repo)
  else
    local host = (host_hint == nil or trim(host_hint) == "") and "gitlab.com" or trim(host_hint)
    url = "https://" .. host .. "/api/v4/projects/" .. encode_component(owner .. "/" .. repo)
  end
  return { url = url, accept = accept, user_agent = "UpgradeAll-Autogen" }
end

--- Maps a probe HTTP status to the Dart RepositoryCheckStatus names.
function forge_url.probe_status(code)
  if type(code) ~= "number" then
    return "network_error"
  end
  if code >= 200 and code < 300 then
    return "exists"
  end
  if code == 404 or code == 410 then
    return "not_found"
  end
  return "network_error"
end

--- Typing-time guess for the Add package field (Dart guessPackageInput).
function forge_url.guess_package_input(raw)
  if type(raw) ~= "string" then
    return nil
  end
  local input = trim(raw)
  if input == "" then
    return nil
  end
  local rest = input:gsub("^https?://", "", 1)
  rest = rest:gsub("^www%.", "", 1)
  local owner, repo = rest:match("^github%.com/([%w%.%-]+)/([%w%.%-]+)")
  if owner ~= nil then
    return {
      provider_id = "github",
      provider_name = "GitHub Releases",
      package_id = "github/" .. owner .. "/" .. repo,
    }
  end
  local fdroid = input:match("f%-droid%.org/packages/([%w%.]+)")
    or input:match("f%-droid%.org/[a-z_]+/packages/([%w%.]+)")
  if fdroid ~= nil then
    return {
      provider_id = "fdroid",
      provider_name = "F-Droid",
      package_id = "android/app/" .. fdroid,
    }
  end
  if input:match("^[a-z0-9_-]+$") == nil and input:match("^[a-z0-9_%-]+/") ~= nil then
    local ok = true
    local count = 0
    for segment in (input .. "/"):gmatch("([^/]*)/") do
      count = count + 1
      if count > 1 and segment:match("^[%w%.@%+%-]+$") == nil then
        ok = false
      end
    end
    if ok and count >= 2 and input:sub(-1) ~= "/" then
      return { provider_id = "package_id", provider_name = "Package ID", package_id = input }
    end
  end
  return nil
end

return forge_url
