-- Maven repository Lua provider.
--
-- Queries {repo}/{group_path}/{artifact}/maven-metadata.xml (default
-- https://repo1.maven.org/maven2), parses <versions><version>...</version>,
-- handles SNAPSHOT/alpha/beta/RC/M milestones, and attaches the artifact URL.

local reg = require("luaclass.registry_common")

local maven = {}

local DEFAULT_REPO = "https://repo1.maven.org/maven2"
local PROVIDER_ID = "maven"

function maven.candidates_from_metadata_xml(xml, spec)
  spec = spec or {}
  if type(xml) ~= "string" then
    return {}
  end
  local repo = reg.trim_trailing_slash(reg.non_empty(spec.repo) or DEFAULT_REPO)
  local group = reg.non_empty(spec.group) or ""
  local artifact = reg.non_empty(spec.artifact) or ""
  local packaging = reg.non_empty(spec.packaging) or "jar"
  local group_path = string.gsub(group, "%.", "/")

  local versions = {}
  local versions_block = string.match(xml, "<versions>(.-)</versions>")
  if versions_block ~= nil then
    for v in string.gmatch(versions_block, "<version>%s*([^<]+)%s*</version>") do
      local t = reg.trim(v)
      if t ~= "" then
        versions[#versions + 1] = t
      end
    end
  end
  if #versions == 0 then
    local rel = string.match(xml, "<release>%s*([^<]+)%s*</release>")
      or string.match(xml, "<latest>%s*([^<]+)%s*</latest>")
    if rel ~= nil and reg.trim(rel) ~= "" then
      versions[1] = reg.trim(rel)
    end
  end

  local raw = {}
  for _, ver in ipairs(versions) do
    local artifacts = {}
    if group_path ~= "" and artifact ~= "" then
      local fname = artifact .. "-" .. ver .. "." .. packaging
      local url = repo .. "/" .. group_path .. "/" .. artifact .. "/" .. reg.url_encode(ver) .. "/" .. fname
      artifacts[1] = {
        name = fname,
        file_name = fname,
        url = url,
      }
    end
    raw[#raw + 1] = {
      version = ver,
      source = PROVIDER_ID,
      artifacts = artifacts,
    }
  end

  return reg.filter_and_sort(raw, spec)
end

function maven.candidates(spec)
  local group = reg.require_string(spec, "group", PROVIDER_ID)
  local artifact = reg.require_string(spec, "artifact", PROVIDER_ID)
  local repo = reg.trim_trailing_slash(reg.non_empty(spec.repo) or DEFAULT_REPO)
  local group_path = string.gsub(group, "%.", "/")
  local url = repo .. "/" .. group_path .. "/" .. reg.url_encode(artifact) .. "/maven-metadata.xml"
  local fetched = reg.fetch_text({
    cache_key = "maven:v1:" .. repo .. ":" .. group .. ":" .. artifact,
    provider = PROVIDER_ID,
    url = url,
    headers = { Accept = "application/xml, text/xml" },
    auth_secret = spec.auth_secret,
  })
  return maven.candidates_from_metadata_xml(fetched.value, spec)
end

function maven.package(spec)
  local group = reg.require_string(spec, "group", PROVIDER_ID)
  local artifact = reg.require_string(spec, "artifact", PROVIDER_ID)
  return reg.build_package(PROVIDER_ID, group .. ":" .. artifact, spec, maven.candidates)
end

return maven
