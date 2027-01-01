local function token_form()
  return {
    kind = "form",
    step_id = "github.token.form",
    title = "GitHub read-only token",
    body = "Optional personal access token to raise rate limit from 60 to 5,000 requests/hour.",
    fields = {
      {
        id = "token",
        label = "Personal Access Token",
        kind = "secret",
        required = true,
        secret_ref = "github.pat",
        placeholder = "github_pat_...",
        help_url = "https://github.com/settings/personal-access-tokens/new?name=UpgradeAll&description=Read-only+releases+and+starred+repositories&starring=read",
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
      provider_id = "github",
      display_name = "GitHub",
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
          title = "Read-only token",
          privacy_level = "account",
          recommended = false,
          one_tap = false,
          capabilities = { "check_updates", "download", "higher_rate_limit" },
        },
      },
      secret_refs = { "github.pat" },
      host_capabilities = {},
    }
  end,

  status = function(ctx)
    local has_pat = ctx.has_secret("github.pat")
    if has_pat then
      return {
        provider_id = "github",
        state = "ready",
        active_mode = "token",
        identity_label = "PAT stored",
        capabilities = { "check_updates", "download", "higher_rate_limit" },
        secret_refs = { { secret_ref = "github.pat", present = true } },
      }
    end
    return {
      provider_id = "github",
      state = "ready",
      active_mode = "anonymous",
      identity_label = "anonymous (60 req/hr)",
      capabilities = { "check_updates", "download" },
      secret_refs = { { secret_ref = "github.pat", present = false } },
    }
  end,

  start = function(mode)
    local selected = mode or "anonymous"
    if selected == "anonymous" then
      return {
        kind = "done",
        step_id = "github.anonymous.done",
        title = "GitHub ready",
        body = "Public GitHub releases work without an account (60 requests/hour).",
        active_mode = "anonymous",
        identity_label = "anonymous (60 req/hr)",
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
      step_id = "github.mode.error",
      title = "Unsupported GitHub mode",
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
      stored = ctx.has_secret("github.pat")
    end
    if not stored then
      return {
        step = {
          kind = "error",
          step_id = "github.token.missing",
          title = "Token required",
          error = {
            code = "secret_missing",
            message = "GitHub token was not stored.",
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
      step_id = "github.token.done",
      title = "GitHub token saved",
      body = "Read-only token is stored in the host SecretStore.",
      active_mode = "token",
      identity_label = "PAT stored",
      capabilities = { "check_updates", "download", "higher_rate_limit" },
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
    if err.kind == "rate_limited" and not secrets["github.pat"] then
      return {
        schema_version = 1,
        code = "github.rate_limited_anonymous",
        severity = "warning",
        title = {
          ["zh-Hans"] = "GitHub 匿名请求已达上限",
          ["zh-Hant"] = "GitHub 匿名請求已達上限",
          ["en-US"] = "GitHub rate limit reached",
        },
        message = {
          ["zh-Hans"] = "当前 IP 每小时最多匿名检查 60 次。配置一个只读 PAT 可提升到 5000 次/小时。",
          ["zh-Hant"] = "目前 IP 每小時最多匿名檢查 60 次。設定一組唯讀 PAT 可提升到 5000 次/小時。",
          ["en-US"] = "Anonymous requests are limited to 60/hr per IP. Add a read-only PAT to raise it to 5,000/hr.",
        },
        links = {
          {
            label = {
              ["zh-Hans"] = "前往 GitHub 创建只读 Token",
              ["zh-Hant"] = "前往 GitHub 建立唯讀 Token",
              ["en-US"] = "Create read-only token on GitHub",
            },
            url = "https://github.com/settings/personal-access-tokens/new?name=UpgradeAll&description=Read-only+releases+and+starred+repositories&starring=read",
          },
        },
        actions = {
          {
            type = "configure_secret",
            primary = true,
            label = {
              ["zh-Hans"] = "填写 GitHub PAT",
              ["zh-Hant"] = "填寫 GitHub PAT",
              ["en-US"] = "Enter GitHub PAT",
            },
            secret = {
              key = "github.pat",
              title = {
                ["zh-Hans"] = "GitHub Personal Access Token",
                ["zh-Hant"] = "GitHub Personal Access Token",
                ["en-US"] = "GitHub Personal Access Token",
              },
              placeholder = "ghp_... / github_pat_...",
              help = {
                ["zh-Hans"] = "公开仓库无需勾选任何权限。",
                ["zh-Hant"] = "公開儲存庫不需勾選任何權限。",
                ["en-US"] = "No scopes needed for public repos.",
              },
              retry_after_save = true,
            },
          },
        },
      }
    end
    return nil
  end,
}
