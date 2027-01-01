local function token_form()
  return {
    kind = "form",
    step_id = "gitee.token.form",
    title = "Gitee personal access token",
    body = "Optional read-only Personal Access Token for Gitee releases, private repositories, and starred projects.",
    fields = {
      {
        id = "token",
        label = "Access Token",
        kind = "secret",
        required = true,
        secret_ref = "gitee.token",
        placeholder = "gitee access token...",
        help_url = "https://gitee.com/profile/personal_access_tokens/new",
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
      provider_id = "gitee",
      display_name = "Gitee",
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
          title = "Personal access token",
          privacy_level = "account",
          recommended = false,
          one_tap = false,
          capabilities = { "check_updates", "download", "private_repos", "starred_repos" },
        },
      },
      secret_refs = { "gitee.token" },
      host_capabilities = {},
    }
  end,

  status = function(ctx)
    local has_token = ctx.has_secret("gitee.token")
    if has_token then
      return {
        provider_id = "gitee",
        state = "ready",
        active_mode = "token",
        identity_label = "token stored",
        capabilities = { "check_updates", "download", "private_repos", "starred_repos" },
        secret_refs = { { secret_ref = "gitee.token", present = true } },
      }
    end
    return {
      provider_id = "gitee",
      state = "ready",
      active_mode = "anonymous",
      identity_label = "anonymous",
      capabilities = { "check_updates", "download" },
      secret_refs = { { secret_ref = "gitee.token", present = false } },
    }
  end,

  start = function(mode)
    local selected = mode or "anonymous"
    if selected == "anonymous" then
      return {
        kind = "done",
        step_id = "gitee.anonymous.done",
        title = "Gitee ready",
        body = "Public Gitee releases work without an account.",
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
      step_id = "gitee.mode.error",
      title = "Unsupported Gitee mode",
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
      stored = ctx.has_secret("gitee.token")
    end
    if not stored then
      return {
        step = {
          kind = "error",
          step_id = "gitee.token.missing",
          title = "Token required",
          error = {
            code = "secret_missing",
            message = "Gitee access token was not stored.",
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
      step_id = "gitee.token.done",
      title = "Gitee token saved",
      body = "Gitee access token is stored in the host SecretStore.",
      active_mode = "token",
      identity_label = "token stored",
      capabilities = { "check_updates", "download", "private_repos", "starred_repos" },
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
    if not (is_rate_limit or is_auth) or secrets["gitee.token"] then
      return nil
    end
    return {
      schema_version = 1,
      code = is_rate_limit and "gitee.rate_limited_anonymous" or "gitee.auth_required",
      severity = "warning",
      title = {
        ["zh-Hans"] = is_rate_limit and "Gitee 请求频率受限"
          or "Gitee 仓库需要访问令牌",
        ["zh-Hant"] = is_rate_limit and "Gitee 請求頻率受限"
          or "Gitee 儲存庫需要存取權杖",
        ["en-US"] = is_rate_limit and "Gitee rate limit reached" or "Gitee access token required",
      },
      message = {
        ["zh-Hans"] = "配置 Gitee 私人令牌（projects、user_info 只读权限）可访问私有仓库、查看星标仓库并提升限额。",
        ["zh-Hant"] = "設定 Gitee 私人權杖（projects、user_info 唯讀權限）即可存取私有儲存庫、檢視星標儲存庫並提升配額。",
        ["en-US"] = "Add a read-only Gitee Personal Access Token (projects, user_info) to access private repos, starred projects, and higher rate limits.",
      },
      links = {
        {
          label = {
            ["zh-Hans"] = "前往 Gitee 创建私人令牌",
            ["zh-Hant"] = "前往 Gitee 建立私人權杖",
            ["en-US"] = "Create personal access token on Gitee",
          },
          url = "https://gitee.com/profile/personal_access_tokens/new",
        },
      },
      actions = {
        {
          type = "configure_secret",
          primary = true,
          label = {
            ["zh-Hans"] = "填写 Gitee 令牌",
            ["zh-Hant"] = "填寫 Gitee 權杖",
            ["en-US"] = "Enter Gitee Token",
          },
          secret = {
            key = "gitee.token",
            title = {
              ["zh-Hans"] = "Gitee 私人令牌",
              ["zh-Hant"] = "Gitee 私人權杖",
              ["en-US"] = "Gitee Personal Access Token",
            },
            placeholder = "gitee access token...",
            help = {
              ["zh-Hans"] = "建议仅勾选 projects 和 user_info 权限。",
              ["zh-Hant"] = "建議僅勾選 projects 與 user_info 權限。",
              ["en-US"] = "Recommended read-only scopes: projects, user_info.",
            },
          },
        },
      },
    }
  end,
}
