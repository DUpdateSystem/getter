-- Built-in release asset helpers shared by every release provider luaclass
-- (GitHub, GitLab, Gitea/Codeberg/Forgejo, Gitee, Bitbucket, SourceForge,
-- Launchpad, Savannah, ourproject, Azure DevOps, ...) and available to
-- user-written Lua rules as `require("luaclass.release_assets")`.
--
--   release_assets.is_apk(asset)            -> boolean
--   release_assets.mime_apk_decision(mime)  -> true | false | nil
--   release_assets.url_basename(url)        -> string | nil
--   release_assets.saved_file_name(name, url, mime) -> string
--   release_assets.changelog_links(text)    -> { { label = ..., url = ... }, ... }
--   release_assets.append_changelog_links(artifacts, text, opts) -> artifacts
--   release_assets.order_apk_first(artifacts) -> artifacts
--
-- APK detection order:
--   1. A specific MIME type reported by the source decides on its own.
--      Generic and ZIP-container types (application/octet-stream,
--      binary/octet-stream, application/zip, application/java-archive,
--      application/x-zip-compressed, */*) and non-MIME values (GitLab
--      link_type such as "package") are ignored.
--   2. Otherwise the asset name, then the download URL's file name, ending in
--      ".apk" marks an APK.
-- No extra network requests are made to discover MIME types.

local release_assets = {}

local APK_MIME_TYPES = {
  ["application/vnd.android.package-archive"] = true,
  ["application/apk"] = true,
  ["application/x-apk"] = true,
}

-- Generic types and ZIP-container types say nothing about whether the file
-- is an APK: uploaders and hosts often label APKs this way, so fall back to
-- the file name instead of deciding "not an APK".
local GENERIC_MIME_TYPES = {
  ["application/octet-stream"] = true,
  ["binary/octet-stream"] = true,
  ["application/binary"] = true,
  ["application/zip"] = true,
  ["application/x-zip"] = true,
  ["application/x-zip-compressed"] = true,
  ["application/zip-compressed"] = true,
  ["application/java-archive"] = true,
  ["application/x-java-archive"] = true,
  ["*/*"] = true,
}

local function non_empty_string(value)
  if type(value) == "string" and value ~= "" then
    return value
  end
  return nil
end

function release_assets.is_apk_filename(name)
  if type(name) ~= "string" then
    return false
  end
  return string.sub(string.lower(name), -4) == ".apk"
end

function release_assets.url_basename(url)
  if type(url) ~= "string" then
    return nil
  end
  local path = string.match(url, "^[^?#]*") or url
  local base = string.match(path, "([^/]+)$")
  if base == nil or base == "" then
    return nil
  end
  return base
end

function release_assets.mime_apk_decision(content_type)
  if type(content_type) ~= "string" then
    return nil
  end
  local mime = string.lower(string.match(content_type, "^[^;]*") or content_type)
  mime = string.match(mime, "^%s*(.-)%s*$") or mime
  if not string.find(mime, "/", 1, true) or GENERIC_MIME_TYPES[mime] then
    return nil
  end
  return APK_MIME_TYPES[mime] == true
end

--- asset: { name = ..., url = ..., file_name = ..., content_type = ... }
function release_assets.is_apk(asset)
  if type(asset) ~= "table" then
    return false
  end
  local by_mime = release_assets.mime_apk_decision(asset.content_type or asset.mime_type)
  if by_mime ~= nil then
    return by_mime
  end
  if release_assets.is_apk_filename(asset.file_name) or release_assets.is_apk_filename(asset.name) then
    return true
  end
  local base = release_assets.url_basename(asset.url or asset.browser_download_url)
  return base ~= nil and release_assets.is_apk_filename(base)
end

local function has_extension(value)
  return type(value) == "string" and string.find(value, "%.%a[%w]*$") ~= nil
end

--- File name to save a download as. Release link labels are often human
--- titles ("HopToDesk 1.46.40"); prefer the URL's file name and make sure
--- APKs end in .apk so installers recognise them.
function release_assets.saved_file_name(name, url, content_type)
  name = non_empty_string(name) or release_assets.url_basename(url) or "download"
  if release_assets.is_apk_filename(name) then
    return name
  end
  local base = release_assets.url_basename(url)
  local is_apk = release_assets.is_apk({ name = name, url = url, content_type = content_type })
  if base ~= nil and has_extension(base) then
    if is_apk and not release_assets.is_apk_filename(base) then
      return base .. ".apk"
    end
    return base
  end
  if is_apk then
    return (base or name) .. ".apk"
  end
  if has_extension(name) then
    return name
  end
  return base or name
end

--- Markdown links in release notes / changelogs. Keeps absolute http(s)
--- links and GitLab-style /uploads/ links, in order, deduplicated by URL.
function release_assets.changelog_links(text)
  local links = {}
  if type(text) ~= "string" or text == "" then
    return links
  end
  local seen = {}
  for label, target in string.gmatch(text, "%[([^%]]*)%]%(%s*<?([^%s>%)]+)>?[^%)]*%)") do
    local lower = string.lower(target)
    if
      (string.sub(lower, 1, 7) == "http://" or string.sub(lower, 1, 8) == "https://" or string.sub(target, 1, 9) == "/uploads/")
      and not seen[target]
    then
      seen[target] = true
      links[#links + 1] = { label = non_empty_string(label), url = target }
    end
  end
  -- Bare absolute URLs that point directly at an .apk file.
  for target in string.gmatch(text, "(https?://[^%s%)%]<\"']+)") do
    local base = release_assets.url_basename(target)
    if base ~= nil and release_assets.is_apk_filename(base) and not seen[target] then
      seen[target] = true
      links[#links + 1] = { label = nil, url = target }
    end
  end
  return links
end

--- Adds changelog links that are not already present as artifacts.
--- opts.resolve(url) may rewrite a link (e.g. /uploads/ -> project URL).
--- opts.skip(label, url) may drop links (e.g. web pages).
--- Links are appended, so provider assets keep priority.
function release_assets.append_changelog_links(artifacts, text, opts)
  opts = opts or {}
  artifacts = artifacts or {}
  local seen = {}
  for _, artifact in ipairs(artifacts) do
    if type(artifact) == "table" and artifact.url ~= nil then
      seen[artifact.url] = true
    end
  end
  for _, link in ipairs(release_assets.changelog_links(text)) do
    local url = link.url
    if type(opts.resolve) == "function" then
      url = opts.resolve(url) or url
    end
    local name = link.label or release_assets.url_basename(url) or url
    if not seen[url] and not (type(opts.skip) == "function" and opts.skip(name, url)) then
      seen[url] = true
      artifacts[#artifacts + 1] = {
        name = name,
        url = url,
        file_name = release_assets.saved_file_name(name, url, nil),
      }
    end
  end
  return artifacts
end

--- Stable partition: identified APKs first, everything else after, so
--- automatic selection prefers APKs while other assets stay available.
function release_assets.order_apk_first(artifacts)
  if type(artifacts) ~= "table" then
    return artifacts
  end
  local apks, others = {}, {}
  for _, artifact in ipairs(artifacts) do
    if release_assets.is_apk(artifact) then
      apks[#apks + 1] = artifact
    else
      others[#others + 1] = artifact
    end
  end
  for _, artifact in ipairs(others) do
    apks[#apks + 1] = artifact
  end
  return apks
end


--- Marks every artifact for which `is_automatic(artifact)` is false as
--- `manual_only`. The runner never picks manual-only artifacts automatically,
--- but keeps them listed so the UI can offer them for manual selection.
function release_assets.mark_manual_only(artifacts, is_automatic)
  if type(artifacts) ~= "table" then
    return artifacts
  end
  for _, artifact in ipairs(artifacts) do
    if type(artifact) == "table" then
      if is_automatic(artifact) then
        artifact.manual_only = nil
      else
        artifact.manual_only = true
      end
    end
  end
  return artifacts
end

--- Marks artifacts that are not identified APKs as manual-only. Use for
--- Android packages whose asset filter asked for APKs only.
function release_assets.mark_non_apk_manual_only(artifacts)
  return release_assets.mark_manual_only(artifacts, release_assets.is_apk)
end

return release_assets
