local function token_form()
  return {
    kind = "form",
    step_id = "codeberg.token.form",
    title = "Codeberg access token",
    body = "Optional read-only Personal Access Token for private repositories or higher limits.",
    fields = {
      {
        id = "token",
        label = "Access Token",
        kind = "secret",
        required = true,
        secret_ref = "codeberg.token",
        placeholder = "codeberg token...",
        help_url = "https://codeberg.org/user/settings/applications",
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
      provider_id = "codeberg",
      display_name = "Codeberg",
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
      secret_refs = { "codeberg.token" },
      host_capabilities = {},
    }
  end,

  status = function(ctx)
    local has_token = ctx.has_secret("codeberg.token")
    if has_token then
      return {
        provider_id = "codeberg",
        state = "ready",
        active_mode = "token",
        identity_label = "token stored",
        capabilities = { "check_updates", "download", "private_repos" },
        secret_refs = { { secret_ref = "codeberg.token", present = true } },
      }
    end
    return {
      provider_id = "codeberg",
      state = "ready",
      active_mode = "anonymous",
      identity_label = "anonymous",
      capabilities = { "check_updates", "download" },
      secret_refs = { { secret_ref = "codeberg.token", present = false } },
    }
  end,

  start = function(mode)
    local selected = mode or "anonymous"
    if selected == "anonymous" then
      return {
        kind = "done",
        step_id = "codeberg.anonymous.done",
        title = "Codeberg ready",
        body = "Public Codeberg releases work without an account.",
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
      step_id = "codeberg.mode.error",
      title = "Unsupported Codeberg mode",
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
      stored = ctx.has_secret("codeberg.token")
    end
    if not stored then
      return {
        step = {
          kind = "error",
          step_id = "codeberg.token.missing",
          title = "Access token required",
          error = {
            code = "missing_secret",
            message = "Enter a Codeberg access token to finish setup.",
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
        step_id = "codeberg.token.done",
        title = "Codeberg token saved",
        body = "Requests to codeberg.org will use your stored access token.",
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
      and ctx.configured_secrets["codeberg.token"] == true
    if has_token and is_rate_limit then
      return nil
    end
    local code = "codeberg.auth_required"
    local title = {
      ["zh-Hans"] = "Codeberg 仓库需要访问令牌",
      ["en-US"] = "Codeberg access token required",
    }
    local message = {
      ["zh-Hans"] = "访问此 Codeberg 仓库返回了权限错误。配置只读访问令牌（read:repository）后重试。",
      ["en-US"] = "Codeberg rejected this request. Add a read-only access token (read:repository) and retry.",
    }
    if is_rate_limit then
      code = "codeberg.rate_limited_anonymous"
      title = {
        ["zh-Hans"] = "Codeberg 请求频率受限",
        ["en-US"] = "Codeberg rate limit reached",
      }
      message = {
        ["zh-Hans"] = "当前匿名请求已触发 Codeberg 频率限制。配置只读访问令牌可提升配额。",
        ["en-US"] = "Anonymous requests hit Codeberg's rate limit. Add a read-only access token to raise the limit.",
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
            ["zh-Hans"] = "前往 Codeberg 创建访问令牌",
            ["en-US"] = "Create access token on Codeberg",
          },
          url = "https://codeberg.org/user/settings/applications",
        },
      },
      actions = {
        {
          type = "configure_secret",
          primary = true,
          label = {
            ["zh-Hans"] = "填写 Codeberg Token",
            ["en-US"] = "Enter Codeberg Token",
          },
          secret = {
            key = "codeberg.token",
            title = {
              ["zh-Hans"] = "Codeberg Access Token",
              ["en-US"] = "Codeberg Access Token",
            },
            placeholder = "token...",
            help = {
              ["zh-Hans"] = "在「应用 → 生成新令牌」中勾选最小只读权限：read:repository（如需浏览星标仓库，额外勾选 read:user）。",
              ["en-US"] = "Under Applications -> Generate New Token, select minimal read-only scopes: read:repository (plus read:user if browsing starred repositories).",
            },
            retry_after_save = true,
          },
        },
      },
    }
  end,
}
