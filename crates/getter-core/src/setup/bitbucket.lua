local function token_form()
  return {
    kind = "form",
    step_id = "bitbucket.token.form",
    title = "Bitbucket access token",
    body = "Optional read-only Repository/Workspace Access Token or username:app_password for Bitbucket.",
    fields = {
      {
        id = "token",
        label = "Access Token or username:app_password",
        kind = "secret",
        required = true,
        secret_ref = "bitbucket.token",
        placeholder = "ATBB... or user:app_password",
        help_url = "https://bitbucket.org/account/settings/app-passwords/new",
      },
    },
    actions = { { id = "save", label = "Save token", style = "primary" } },
  }
end

return {
  describe = function()
    return {
      provider_id = "bitbucket",
      display_name = "Bitbucket",
      platforms = { "android", "linux", "windows", "macos", "freebsd" },
      modes = {
        {
          id = "anonymous",
          title = "No account",
          privacy_level = "none",
          recommended = true,
          one_tap = true,
          capabilities = { "check_updates", "download" },
        },
        {
          id = "token",
          title = "Access token / App password",
          privacy_level = "account",
          recommended = false,
          one_tap = false,
          capabilities = { "check_updates", "download", "private_repos" },
        },
      },
      secret_refs = { "bitbucket.token" },
      host_capabilities = {},
    }
  end,

  status = function(ctx)
    local has_token = ctx.has_secret("bitbucket.token")
    return {
      provider_id = "bitbucket",
      state = "ready",
      active_mode = has_token and "token" or "anonymous",
      identity_label = has_token and "token stored" or "anonymous",
      capabilities = has_token and { "check_updates", "download", "private_repos" }
        or { "check_updates", "download" },
      secret_refs = { { secret_ref = "bitbucket.token", present = has_token } },
    }
  end,

  start = function(mode)
    local selected = mode or "anonymous"
    if selected == "anonymous" then
      return {
        kind = "done",
        step_id = "bitbucket.anonymous.done",
        title = "Bitbucket ready",
        body = "Public Bitbucket downloads and tags work without an account.",
        active_mode = "anonymous",
        identity_label = "anonymous",
        capabilities = { "check_updates", "download" },
        actions = { { id = "done", label = "Done", style = "primary" } },
      }
    end
    if selected == "token" then
      return { step = token_form(), session_state = { stage = "token_form" } }
    end
    return {
      kind = "error",
      step_id = "bitbucket.mode.error",
      title = "Unsupported Bitbucket mode",
      error = {
        code = "unsupported_mode",
        message = "Unknown setup mode: " .. tostring(selected),
        recoverable = true,
        fallback_mode = "anonymous",
      },
      actions = { { id = "retry", label = "Use anonymous", style = "primary" } },
    }
  end,

  submit = function(_, input, ctx)
    local token = input.token
    local stored = type(token) == "table" and token.present == true
    if not stored and ctx ~= nil then
      stored = ctx.has_secret("bitbucket.token")
    end
    if not stored then
      return {
        step = {
          kind = "error",
          step_id = "bitbucket.token.missing",
          title = "Token required",
          error = {
            code = "secret_missing",
            message = "Bitbucket token was not stored.",
            recoverable = true,
            fallback_mode = "token",
          },
          actions = { { id = "retry", label = "Try again", style = "primary" } },
        },
        session_state = { stage = "token_form" },
      }
    end
    return {
      kind = "done",
      step_id = "bitbucket.token.done",
      title = "Bitbucket token saved",
      body = "Bitbucket token is stored in the host SecretStore.",
      active_mode = "token",
      identity_label = "token stored",
      capabilities = { "check_updates", "download", "private_repos" },
      actions = { { id = "done", label = "Done", style = "primary" } },
    }
  end,

  on_error = function(err, ctx)
    if type(err) ~= "table" or type(ctx) ~= "table" then
      return nil
    end
    local secrets = type(ctx.configured_secrets) == "table" and ctx.configured_secrets or {}
    local is_rate_limit = err.kind == "rate_limited" or err.status == 429
    local is_auth = err.kind == "auth_required" or err.status == 401 or err.status == 403
    if not (is_rate_limit or is_auth) or secrets["bitbucket.token"] then
      return nil
    end
    return {
      schema_version = 1,
      code = is_rate_limit and "bitbucket.rate_limited_anonymous" or "bitbucket.auth_required",
      severity = "warning",
      title = {
        ["zh-Hans"] = "Bitbucket 需要访问令牌",
        ["zh-Hant"] = "Bitbucket 需要存取權杖",
        ["en-US"] = "Bitbucket access token required",
      },
      message = {
        ["zh-Hans"] = "配置 Bitbucket Access Token（或 username:app_password，仅需 repository:read 权限）后重试。",
        ["zh-Hant"] = "設定 Bitbucket Access Token（或 username:app_password，僅需 repository:read 權限）後重試。",
        ["en-US"] = "Add a read-only Bitbucket Access Token (or username:app_password with repository:read) and retry.",
      },
      links = {
        {
          label = {
            ["zh-Hans"] = "前往 Bitbucket 创建令牌",
            ["zh-Hant"] = "前往 Bitbucket 建立權杖",
            ["en-US"] = "Create App Password on Bitbucket",
          },
          url = "https://bitbucket.org/account/settings/app-passwords/new",
        },
      },
      actions = {
        {
          type = "configure_secret",
          primary = true,
          label = {
            ["zh-Hans"] = "填写 Bitbucket 令牌",
            ["zh-Hant"] = "填寫 Bitbucket 權杖",
            ["en-US"] = "Enter Bitbucket Token",
          },
          secret = {
            key = "bitbucket.token",
            title = {
              ["zh-Hans"] = "Bitbucket 访问令牌",
              ["zh-Hant"] = "Bitbucket 存取權杖",
              ["en-US"] = "Bitbucket Access Token",
            },
            placeholder = "ATBB... or user:app_password",
            help = {
              ["zh-Hans"] = "支持 Access Token（Bearer）或 username:app_password（Basic）。",
              ["zh-Hant"] = "支援 Access Token（Bearer）或 username:app_password（Basic）。",
              ["en-US"] = "Supports Access Token (Bearer) or username:app_password (Basic).",
            },
          },
        },
      },
    }
  end,
}
