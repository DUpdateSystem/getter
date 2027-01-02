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

-- Shared Android ABI aliases & detection used by every release provider
-- luaclass (GitHub, GitLab, Gitea/Codeberg/Forgejo, Gitee, Bitbucket, ...).
release_assets.ANDROID_ABI_KEYS = {
  aarch64 = { "aarch64", "arm64-v8a", "arm64" },
  arm = { "arm", "armeabi-v7a", "armv7" },
  x86_64 = { "x86_64" },
  x86 = { "x86" },
  riscv64 = { "riscv64" },
}

release_assets.ANDROID_COMPATIBLE_ARCH = {
  aarch64 = "arm",
  x86_64 = "x86",
}

release_assets.ANDROID_ABI_TOKENS = {
  ["arm64-v8a"] = "aarch64", ["armeabi-v7a"] = "arm",
  arm64_v8a = "aarch64", arm64v8a = "aarch64",
  arm64 = "aarch64", aarch64 = "aarch64", armv8a = "aarch64", armv8 = "aarch64", v8a = "aarch64",
  armeabi_v7a = "arm", armeabiv7a = "arm",
  armv7a = "arm", armv7 = "arm", v7a = "arm", armeabi = "arm", arm32 = "arm",
  x86_64 = "x86_64", amd64 = "x86_64", x64 = "x86_64",
  x86 = "x86", i686 = "x86", i386 = "x86", ia32 = "x86",
  riscv64 = "riscv64",
}

local UNIVERSAL_ABI_TOKENS = {
  universal = true,
  all = true,
  noarch = true,
  fat = true,
  multi = true,
}

function release_assets.normalize_android_arch(arch)
  if type(arch) ~= "string" then
    return arch
  end
  local lower = string.lower(string.match(arch, "^%s*(.-)%s*$") or arch)
  if lower == "armv7" or lower == "armv7a" or lower == "armv7l" then
    return "arm"
  end
  return release_assets.ANDROID_ABI_TOKENS[lower] or lower
end

--- Detects canonical Android arch keys (e.g. aarch64, arm, x86_64, x86, riscv64)
--- encoded in an APK filename.
function release_assets.detect_android_abis(name)
  if type(name) ~= "string" then
    return {}
  end
  local stem = string.lower(name)
  stem = string.gsub(stem, "%.apk$", "")
  local tokens = {}
  for token in string.gmatch(stem, "[%w]+") do
    tokens[#tokens + 1] = token
  end
  local found = {}
  local i = 1
  while i <= #tokens do
    local pair = tokens[i] .. "-" .. (tokens[i + 1] or "")
    local abi = nil
    if pair == "arm64-v8a" or pair == "armeabi-v7a" then
      abi = release_assets.ANDROID_ABI_TOKENS[pair]
      i = i + 1
    elseif pair == "x86-64" then
      abi = "x86_64"
      i = i + 1
    else
      abi = release_assets.ANDROID_ABI_TOKENS[tokens[i]]
    end
    if abi ~= nil then
      found[abi] = true
    end
    i = i + 1
  end
  return found
end

function release_assets.is_universal_apk_name(name)
  if type(name) ~= "string" then
    return false
  end
  local stem = string.lower(name)
  stem = string.gsub(stem, "%.apk$", "")
  for token in string.gmatch(stem, "[%w]+") do
    if UNIVERSAL_ABI_TOKENS[token] then
      return true
    end
  end
  return false
end

--- Resolves an ordered list of preferred canonical Android arches.
--- Uses `preferred_abis` when provided; otherwise uses `getter.arch` on Android.
function release_assets.preferred_android_abis(preferred_abis)
  local out = {}
  local seen = {}
  local function push(arch)
    local norm = release_assets.normalize_android_arch(arch)
    if type(norm) == "string" and norm ~= "" and not seen[norm] then
      seen[norm] = true
      out[#out + 1] = norm
    end
  end
  if type(preferred_abis) == "table" and #preferred_abis > 0 then
    for _, abi in ipairs(preferred_abis) do
      push(abi)
    end
    return out
  end
  -- Explicit caller preference (request preferred_abis) wins over the
  -- process architecture, matching the former runner policy.
  if type(getter) == "table" and type(getter.preferred_abis) == "table" then
    for _, abi in ipairs(getter.preferred_abis) do
      push(abi)
    end
    if #out > 0 then
      return out
    end
  end
  if type(getter) == "table" and getter.platform == "android" and type(getter.arch) == "string" then
    local primary = release_assets.normalize_android_arch(getter.arch)
    push(primary)
    local compat = release_assets.ANDROID_COMPATIBLE_ARCH[primary]
    if compat ~= nil then
      push(compat)
    end
  end
  return out
end

local function on_android()
  return type(getter) == "table" and getter.platform == "android"
end

local function desktop_apk_rank(artifact)
  local fname = non_empty_string(artifact.file_name) or non_empty_string(artifact.name) or ""
  local detected = release_assets.detect_android_abis(fname)
  if next(detected) == nil then
    return 0
  end
  if detected["aarch64"] then
    return 1
  end
  return 2
end

local function apk_abi_rank(artifact, abis)
  local fname = non_empty_string(artifact.file_name) or non_empty_string(artifact.name) or ""
  local detected = release_assets.detect_android_abis(fname)
  local has_specific = next(detected) ~= nil
  if not has_specific then
    if release_assets.is_universal_apk_name(fname) then
      return 1
    end
    return 2
  end
  local primary = abis[1]
  if detected[primary] then
    return 0
  end
  for i = 2, #abis do
    if detected[abis[i]] then
      return 2 + i
    end
  end
  return 100
end

--- Orders APK artifacts ahead of non-APKs. When preferred Android ABIs are
--- supplied (or on Android via `getter.arch`), APKs are ranked:
---   primary ABI -> universal -> unspecified -> compatible secondary ABI -> other.
--- Original relative order is preserved within each tier.
function release_assets.order_apk_first(artifacts, preferred_abis)
  if type(artifacts) ~= "table" then
    return artifacts
  end
  local apks = {}
  local others = {}
  for idx, artifact in ipairs(artifacts) do
    if release_assets.is_apk(artifact) then
      apks[#apks + 1] = { idx = idx, artifact = artifact }
    else
      others[#others + 1] = artifact
    end
  end
  local abis = release_assets.preferred_android_abis(preferred_abis)
  if #abis > 0 and #apks > 1 then
    table.sort(apks, function(a, b)
      local ra_rank = apk_abi_rank(a.artifact, abis)
      local rb_rank = apk_abi_rank(b.artifact, abis)
      if ra_rank ~= rb_rank then
        return ra_rank < rb_rank
      end
      return a.idx < b.idx
    end)
  elseif #abis == 0 and #apks > 1 and not on_android() then
    -- Non-Android host without an explicit preference: universal /
    -- arch-agnostic APKs first, then arm64-v8a, then the rest (former runner
    -- behaviour for desktop/CLI hosts).
    table.sort(apks, function(a, b)
      local ra_rank = desktop_apk_rank(a.artifact)
      local rb_rank = desktop_apk_rank(b.artifact)
      if ra_rank ~= rb_rank then
        return ra_rank < rb_rank
      end
      return a.idx < b.idx
    end)
  end
  if #abis > 0 and #apks > 0 then
    -- APKs built only for incompatible ABIs are never an automatic choice.
    -- If no compatible APK remains automatic, nothing in the release is, so
    -- the runner reports the candidate without automatic actions instead of
    -- downloading an APK the device cannot install.
    local compatible_automatic = false
    for _, item in ipairs(apks) do
      local artifact = item.artifact
      if apk_abi_rank(artifact, abis) >= 100 then
        artifact.manual_only = true
      elseif not artifact.manual_only then
        compatible_automatic = true
      end
    end
    if not compatible_automatic then
      for _, artifact in ipairs(artifacts) do
        if type(artifact) == "table" then
          artifact.manual_only = true
        end
      end
    end
  end
  local ordered = {}
  for _, item in ipairs(apks) do
    ordered[#ordered + 1] = item.artifact
  end
  for _, artifact in ipairs(others) do
    ordered[#ordered + 1] = artifact
  end
  return ordered
end

function release_assets.mark_manual_only(artifacts, is_automatic)
  if type(artifacts) ~= "table" then
    return artifacts
  end
  for _, artifact in ipairs(artifacts) do
    if type(artifact) == "table" then
      if is_automatic(artifact) then
        -- Keep flags set earlier (e.g. incompatible-ABI APKs marked by
        -- order_apk_first); this helper only ever adds manual_only.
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
