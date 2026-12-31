local function token_form()
  return {
    kind = "form",
    step_id = "azure_devops.token.form",
    title = "Azure DevOps Personal Access Token",
    body = "Optional read-only PAT (Code: Read) for Azure DevOps Services or self-hosted Azure DevOps Server.",
    fields = {
      {
        id = "pat",
        label = "Personal Access Token",
        kind = "secret",
        required = true,
        secret_ref = "azure_devops.pat",
        placeholder = "azure devops pat...",
        help_url = "https://dev.azure.com/_usersSettings/tokens",
      },
    },
    actions = { { id = "save", label = "Save PAT", style = "primary" } },
  }
end

return {
  describe = function()
    return {
      provider_id = "azure_devops",
      display_name = "Azure DevOps",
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
          id = "pat",
          title = "Personal Access Token",
          privacy_level = "account",
          recommended = false,
          one_tap = false,
          capabilities = { "check_updates", "download", "private_repos" },
        },
      },
      secret_refs = { "azure_devops.pat" },
      host_capabilities = {},
    }
  end,

  status = function(ctx)
    local has_token = ctx.has_secret("azure_devops.pat")
    return {
      provider_id = "azure_devops",
      state = "ready",
      active_mode = has_token and "pat" or "anonymous",
      identity_label = has_token and "PAT stored" or "anonymous",
      capabilities = has_token and { "check_updates", "download", "private_repos" }
        or { "check_updates", "download" },
      secret_refs = { { secret_ref = "azure_devops.pat", present = has_token } },
    }
  end,

  start = function(mode)
    local selected = mode or "anonymous"
    if selected == "anonymous" then
      return {
        kind = "done",
        step_id = "azure_devops.anonymous.done",
        title = "Azure DevOps ready",
        body = "Public Azure DevOps repositories work without an account.",
        active_mode = "anonymous",
        identity_label = "anonymous",
        capabilities = { "check_updates", "download" },
        actions = { { id = "done", label = "Done", style = "primary" } },
      }
    end
    if selected == "pat" then
      return { step = token_form(), session_state = { stage = "token_form" } }
    end
    return {
      kind = "error",
      step_id = "azure_devops.mode.error",
      title = "Unsupported Azure DevOps mode",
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
    local pat = input.pat
    local stored = type(pat) == "table" and pat.present == true
    if not stored and ctx ~= nil then
      stored = ctx.has_secret("azure_devops.pat")
    end
    if not stored then
      return {
        step = {
          kind = "error",
          step_id = "azure_devops.pat.missing",
          title = "PAT required",
          error = {
            code = "secret_missing",
            message = "Azure DevOps PAT was not stored.",
            recoverable = true,
            fallback_mode = "pat",
          },
          actions = { { id = "retry", label = "Try again", style = "primary" } },
        },
        session_state = { stage = "token_form" },
      }
    end
    return {
      kind = "done",
      step_id = "azure_devops.pat.done",
      title = "Azure DevOps PAT saved",
      body = "Azure DevOps PAT is stored in the host SecretStore.",
      active_mode = "pat",
      identity_label = "PAT stored",
      capabilities = { "check_updates", "download", "private_repos" },
      actions = { { id = "done", label = "Done", style = "primary" } },
    }
  end,

  on_error = function(err, ctx)
    if type(err) ~= "table" or type(ctx) ~= "table" then
      return nil
    end
    local secrets = type(ctx.configured_secrets) == "table" and ctx.configured_secrets or {}
    local is_auth = err.kind == "auth_required"
      or err.status == 401
      or err.status == 403
      or err.status == 203
    if not is_auth or secrets["azure_devops.pat"] then
      return nil
    end
    return {
      schema_version = 1,
      code = "azure_devops.auth_required",
      severity = "warning",
      title = {
        ["zh-Hans"] = "Azure DevOps 需要个人访问令牌 (PAT)",
        ["zh-Hant"] = "Azure DevOps 需要個人存取權杖 (PAT)",
        ["en-US"] = "Azure DevOps PAT required",
      },
      message = {
        ["zh-Hans"] = "访问此 Azure DevOps 仓库需要个人访问令牌（仅需 Code: Read 只读权限）。自建 Azure DevOps Server 可在对应主机下配置独立 PAT。",
        ["zh-Hant"] = "存取此 Azure DevOps 儲存庫需要個人存取權杖（僅需 Code: Read 唯讀權限）。自架 Azure DevOps Server 可於對應主機設定獨立 PAT。",
        ["en-US"] = "This Azure DevOps repository requires a Personal Access Token (Code: Read). Self-hosted Azure DevOps Server instances support host-scoped PATs.",
      },
      links = {
        {
          label = {
            ["zh-Hans"] = "前往 Azure DevOps 创建 PAT",
            ["zh-Hant"] = "前往 Azure DevOps 建立 PAT",
            ["en-US"] = "Create PAT on Azure DevOps",
          },
          url = "https://dev.azure.com/_usersSettings/tokens",
        },
      },
      actions = {
        {
          type = "configure_secret",
          primary = true,
          label = {
            ["zh-Hans"] = "填写 Azure DevOps PAT",
            ["zh-Hant"] = "填寫 Azure DevOps PAT",
            ["en-US"] = "Enter Azure DevOps PAT",
          },
          secret = {
            key = "azure_devops.pat",
            title = {
              ["zh-Hans"] = "Azure DevOps PAT",
              ["zh-Hant"] = "Azure DevOps PAT",
              ["en-US"] = "Azure DevOps PAT",
            },
            placeholder = "azure devops pat...",
            help = {
              ["zh-Hans"] = "仅需勾选 Code (Read) 只读权限。",
              ["zh-Hant"] = "僅需勾選 Code (Read) 唯讀權限。",
              ["en-US"] = "Only Code (Read) scope is needed.",
            },
          },
        },
      },
    }
  end,
}
