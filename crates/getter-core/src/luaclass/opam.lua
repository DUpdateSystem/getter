-- opam (OCaml) repository Lua provider.
--
-- Queries {repo}/packages/{pkg}/ (default https://opam.ocaml.org) without
-- requiring the opam CLI, extracts package versions from index links
-- ({pkg}.{version}/), and handles opam tilde prereleases (e.g. 1.0~beta1).

local reg = require("luaclass.registry_common")

local opam = {}

local DEFAULT_REPO = "https://opam.ocaml.org"
local PROVIDER_ID = "opam"

local function escape_lua_pattern(s)
  return (string.gsub(s, "([%(%)%.%%%+%-%*%?%[%]%^%$])", "%%%1"))
end

function opam.candidates_from_html(html, spec)
  spec = spec or {}
  if type(html) ~= "string" then
    return {}
  end
  local pkg_name = reg.non_empty(spec.pkg) or reg.non_empty(spec.package)
  if pkg_name == nil then
    return {}
  end
  local repo = reg.trim_trailing_slash(reg.non_empty(spec.repo) or DEFAULT_REPO)
  local escaped_pkg = escape_lua_pattern(pkg_name)
  local raw = {}

  -- Match href values pointing to "{pkg}.{version}" or ".../{pkg}.{version}/"
  for href in string.gmatch(html, [=[href%s*=%s*["']([^"']+)["']]=]) do
    local clean = string.gsub(href, "/+$", "")
    local tail = string.match(clean, "([^/]+)$") or clean
    local ver = string.match(tail, "^" .. escaped_pkg .. "%.(.+)$")
    if ver ~= nil then
      -- Strip query/fragment if any
      ver = string.gsub(ver, "[?#].*$", "")
      ver = reg.trim(ver)
      if ver ~= "" then
        raw[#raw + 1] = {
          version = ver,
          source = PROVIDER_ID,
          artifacts = {
            {
              name = pkg_name .. "." .. ver .. "/opam",
              file_name = "opam",
              url = repo .. "/packages/" .. reg.url_encode(pkg_name) .. "/" .. reg.url_encode(pkg_name .. "." .. ver) .. "/opam",
            },
          },
        }
      end
    end
  end

  return reg.filter_and_sort(raw, spec)
end

function opam.candidates(spec)
  if type(spec) ~= "table" then
    error("opam expects a table")
  end
  local pkg_name = reg.non_empty(spec.pkg) or reg.non_empty(spec.package)
  if pkg_name == nil then
    error("opam requires non-empty string field 'pkg' (or 'package')")
  end
  local repo = reg.trim_trailing_slash(reg.non_empty(spec.repo) or DEFAULT_REPO)
  local url = repo .. "/packages/" .. reg.url_encode(pkg_name) .. "/"
  local fetched = reg.fetch_text({
    cache_key = "opam:v1:" .. repo .. ":" .. pkg_name,
    provider = PROVIDER_ID,
    url = url,
    headers = { Accept = "text/html, application/xhtml+xml" },
    auth_secret = spec.auth_secret,
  })
  return opam.candidates_from_html(fetched.value, spec)
end

function opam.package(spec)
  if type(spec) ~= "table" then
    error("opam.package expects a table")
  end
  local pkg_name = reg.non_empty(spec.pkg) or reg.non_empty(spec.package)
  if pkg_name == nil then
    error("opam requires non-empty string field 'pkg' (or 'package')")
  end
  return reg.build_package(PROVIDER_ID, pkg_name, spec, opam.candidates)
end

return opam
