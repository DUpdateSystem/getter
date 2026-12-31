local function token_form()
  return {
    kind = "form",
    step_id = "gitlab.token.form",
    title = "GitLab private token",
    body = "Optional read-only PRIVATE-TOKEN for higher limits or private projects.",
    fields = {
      {
        id = "private_token",
        label = "Private Token",
        kind = "secret",
        required = true,
        secret_ref = "gitlab.private_token",
        placeholder = "glpat-...",
        help_url = "https://gitlab.com/-/user_settings/personal_access_tokens?name=UpgradeAll&description=Read-only+releases+and+starred+projects&scopes=read_api",
      },
    },
    actions = {
      { id = "save", label = "Save token", style = "primary" },
    },
  }
end

return {
  describe = function()
    return {
      provider_id = "gitlab",
      display_name = "GitLab",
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
          title = "Private token",
          privacy_level = "account",
          recommended = false,
          one_tap = false,
          capabilities = { "check_updates", "download", "private_projects" },
        },
      },
      secret_refs = { "gitlab.private_token" },
      host_capabilities = {},
    }
  end,

  status = function(ctx)
    local has_token = ctx.has_secret("gitlab.private_token")
    if has_token then
      return {
        provider_id = "gitlab",
        state = "ready",
        active_mode = "token",
        identity_label = "token stored",
        capabilities = { "check_updates", "download", "private_projects" },
        secret_refs = { { secret_ref = "gitlab.private_token", present = true } },
      }
    end
    return {
      provider_id = "gitlab",
      state = "ready",
      active_mode = "anonymous",
      identity_label = "anonymous",
      capabilities = { "check_updates", "download" },
      secret_refs = { { secret_ref = "gitlab.private_token", present = false } },
    }
  end,

  start = function(mode)
    local selected = mode or "anonymous"
    if selected == "anonymous" then
      return {
        kind = "done",
        step_id = "gitlab.anonymous.done",
        title = "GitLab ready",
        body = "Public GitLab releases work without an account.",
        active_mode = "anonymous",
        identity_label = "anonymous",
        capabilities = { "check_updates", "download" },
        actions = {
          { id = "done", label = "Done", style = "primary" },
        },
      }
    end
    if selected == "token" then
      return {
        step = token_form(),
        session_state = { stage = "token_form" },
      }
    end
    return {
      kind = "error",
      step_id = "gitlab.mode.error",
      title = "Unsupported GitLab mode",
      error = {
        code = "unsupported_mode",
        message = "Unknown setup mode: " .. tostring(selected),
        recoverable = true,
        fallback_mode = "anonymous",
      },
      actions = {
        { id = "retry", label = "Use anonymous", style = "primary" },
      },
    }
  end,

  submit = function(_, input, ctx)
    local token = input.private_token
    local stored = type(token) == "table" and token.present == true
    if not stored and ctx ~= nil then
      stored = ctx.has_secret("gitlab.private_token")
    end
    if not stored then
      return {
        step = {
          kind = "error",
          step_id = "gitlab.token.missing",
          title = "Token required",
          error = {
            code = "secret_missing",
            message = "GitLab private token was not stored.",
            recoverable = true,
            fallback_mode = "token",
          },
          actions = {
            { id = "retry", label = "Try again", style = "primary" },
          },
        },
        session_state = { stage = "token_form" },
      }
    end
    return {
      kind = "done",
      step_id = "gitlab.token.done",
      title = "GitLab token saved",
      body = "Private token is stored in the host SecretStore.",
      active_mode = "token",
      identity_label = "token stored",
      capabilities = { "check_updates", "download", "private_projects" },
      actions = {
        { id = "done", label = "Done", style = "primary" },
      },
    }
  end,

  on_error = function(err, ctx)
    if type(err) ~= "table" or type(ctx) ~= "table" then
      return nil
    end
    local secrets = type(ctx.configured_secrets) == "table" and ctx.configured_secrets or {}
    local is_rate_limit = err.kind == "rate_limited" or err.status == 429
    local is_auth = err.kind == "auth_required" or err.status == 401 or err.status == 403
    if not (is_rate_limit or is_auth) or secrets["gitlab.private_token"] then
      return nil
    end
    local code = "gitlab.auth_required"
    local title = {
      zh = "GitLab 仓库需要访问令牌",
      en = "GitLab access token required",
    }
    local message = {
      zh = "访问此 GitLab 项目返回了权限错误。配置只读 Private Token（read_api）后重试。",
      en = "GitLab rejected this request. Add a read-only Private Token (read_api) and retry.",
    }
    if is_rate_limit then
      code = "gitlab.rate_limited_anonymous"
      title = {
        zh = "GitLab 请求频率受限",
        en = "GitLab rate limit reached",
      }
      message = {
        zh = "当前匿名请求已触发 GitLab 频率限制。配置只读 Private Token 可提升配额。",
        en = "Anonymous requests hit GitLab's rate limit. Add a read-only Private Token to raise the limit.",
      }
    end
    return {
      schema_version = 1,
      code = code,
      severity = "warning",
      title = title,
      message = message,
      links = {
        {
          label = {
            zh = "前往 GitLab 创建只读 Token",
            en = "Create read-only token on GitLab",
          },
          url = "https://gitlab.com/-/user_settings/personal_access_tokens?name=UpgradeAll&description=Read-only+releases+and+starred+projects&scopes=read_api",
        },
      },
      actions = {
        {
          type = "configure_secret",
          primary = true,
          label = {
            zh = "填写 GitLab Token",
            en = "Enter GitLab Token",
          },
          secret = {
            key = "gitlab.private_token",
            title = {
              zh = "GitLab Private Token",
              en = "GitLab Private Token",
            },
            placeholder = "glpat-...",
            help = {
              zh = "仅需勾选 read_api 只读权限。",
              en = "Only the read_api scope is needed.",
            },
            retry_after_save = true,
          },
        },
      },
    }
  end,
}
