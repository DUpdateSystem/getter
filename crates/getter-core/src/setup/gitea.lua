local function token_form()
  return {
    kind = "form",
    step_id = "gitea.token.form",
    title = "Gitea / Forgejo access token",
    body = "Optional read-only Personal Access Token for self-hosted Gitea or Forgejo instances.",
    fields = {
      {
        id = "token",
        label = "Access Token",
        kind = "secret",
        required = true,
        secret_ref = "gitea.token",
        placeholder = "gitea/forgejo token...",
        help_url = "https://docs.gitea.com/development/api-usage",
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
      provider_id = "gitea",
      display_name = "Gitea / Forgejo",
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
          title = "Access token",
          privacy_level = "account",
          recommended = false,
          one_tap = false,
          capabilities = { "check_updates", "download", "private_repos" },
        },
      },
      secret_refs = { "gitea.token" },
      host_capabilities = {},
    }
  end,

  status = function(ctx)
    local has_token = ctx.has_secret("gitea.token")
    if has_token then
      return {
        provider_id = "gitea",
        state = "ready",
        active_mode = "token",
        identity_label = "token stored",
        capabilities = { "check_updates", "download", "private_repos" },
        secret_refs = { { secret_ref = "gitea.token", present = true } },
      }
    end
    return {
      provider_id = "gitea",
      state = "ready",
      active_mode = "anonymous",
      identity_label = "anonymous",
      capabilities = { "check_updates", "download" },
      secret_refs = { { secret_ref = "gitea.token", present = false } },
    }
  end,

  start = function(mode)
    local selected = mode or "anonymous"
    if selected == "anonymous" then
      return {
        kind = "done",
        step_id = "gitea.anonymous.done",
        title = "Gitea / Forgejo ready",
        body = "Public Gitea and Forgejo releases work without an account.",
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
      step_id = "gitea.mode.error",
      title = "Unsupported Gitea / Forgejo mode",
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
    local token = input.token
    local stored = type(token) == "table" and token.present == true
    if not stored and ctx ~= nil then
      stored = ctx.has_secret("gitea.token")
    end
    if not stored then
      return {
        step = {
          kind = "error",
          step_id = "gitea.token.missing",
          title = "Access token required",
          error = {
            code = "missing_secret",
            message = "Enter a Gitea / Forgejo access token to finish setup.",
            recoverable = true,
            fallback_mode = "anonymous",
          },
          actions = {
            { id = "retry", label = "Try again", style = "primary" },
          },
        },
        session_state = { stage = "token_form" },
      }
    end
    return {
      step = {
        kind = "done",
        step_id = "gitea.token.done",
        title = "Gitea / Forgejo token saved",
        body = "Requests to Gitea / Forgejo instances will use your stored access token.",
        active_mode = "token",
        identity_label = "token stored",
        capabilities = { "check_updates", "download", "private_repos" },
        actions = {
          { id = "done", label = "Done", style = "primary" },
        },
      },
      session_state = { stage = "done" },
    }
  end,

  on_error = function(err, ctx)
    if type(err) ~= "table" then
      return nil
    end
    local status = err.status
    local is_rate_limit = status == 429 or err.kind == "rate_limited"
    local is_auth = status == 401 or status == 403 or err.kind == "auth_required"
    if not is_rate_limit and not is_auth then
      return nil
    end
    local has_token = type(ctx) == "table"
      and type(ctx.configured_secrets) == "table"
      and ctx.configured_secrets["gitea.token"] == true
    if has_token and is_rate_limit then
      return nil
    end
    local code = "gitea.auth_required"
    local title = {
      ["zh-Hans"] = "Gitea / Forgejo 仓库需要访问令牌",
      ["en-US"] = "Gitea / Forgejo access token required",
    }
    local message = {
      ["zh-Hans"] = "访问此 Gitea / Forgejo 仓库返回了权限错误。配置只读访问令牌（read:repository）后重试。",
      ["en-US"] = "The Gitea / Forgejo server rejected this request. Add a read-only access token (read:repository) and retry.",
    }
    if is_rate_limit then
      code = "gitea.rate_limited_anonymous"
      title = {
        ["zh-Hans"] = "Gitea / Forgejo 请求频率受限",
        ["en-US"] = "Gitea / Forgejo rate limit reached",
      }
      message = {
        ["zh-Hans"] = "当前匿名请求已触发频率限制。配置只读访问令牌可提升配额。",
        ["en-US"] = "Anonymous requests hit the rate limit. Add a read-only access token to raise the limit.",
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
            ["zh-Hans"] = "查看 Gitea API 令牌文档",
            ["en-US"] = "Gitea API token documentation",
          },
          url = "https://docs.gitea.com/development/api-usage",
        },
      },
      actions = {
        {
          type = "configure_secret",
          primary = true,
          label = {
            ["zh-Hans"] = "填写 Gitea / Forgejo Token",
            ["en-US"] = "Enter Gitea / Forgejo Token",
          },
          secret = {
            key = "gitea.token",
            title = {
              ["zh-Hans"] = "Gitea / Forgejo Access Token",
              ["en-US"] = "Gitea / Forgejo Access Token",
            },
            placeholder = "token...",
            help = {
              ["zh-Hans"] = "在对应实例的「用户设置 → 应用（/user/settings/applications）」中创建令牌，勾选最小只读权限：read:repository（如需浏览星标仓库，额外勾选 read:user）。",
              ["en-US"] = "Open User Settings -> Applications (/user/settings/applications) on your instance and create a token with minimal read-only scopes: read:repository (plus read:user if browsing starred repositories).",
            },
            retry_after_save = true,
          },
        },
      },
    }
  end,
}
