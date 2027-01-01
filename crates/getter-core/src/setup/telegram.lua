local function mtproto_credentials_form()
  return {
    kind = "form",
    step_id = "telegram.mtproto.credentials",
    title = "Telegram MTProto API credentials",
    body = "Apply for your own api_id and api_hash at https://my.telegram.org/apps (sign in -> API development tools -> create app -> copy api_id & api_hash). UpgradeAll never bundles shared API credentials.",
    fields = {
      {
        id = "api_id",
        label = "App api_id",
        kind = "secret",
        required = true,
        secret_ref = "telegram.api_id",
        placeholder = "12345678",
        help_url = "https://my.telegram.org/apps",
      },
      {
        id = "api_hash",
        label = "App api_hash",
        kind = "secret",
        required = true,
        secret_ref = "telegram.api_hash",
        placeholder = "0123456789abcdef0123456789abcdef",
        help_url = "https://my.telegram.org/apps",
      },
    },
    actions = {
      { id = "save", label = "Save API credentials", style = "primary" },
    },
  }
end

return {
  describe = function()
    return {
      provider_id = "telegram",
      display_name = "Telegram Channel",
      platforms = { "android", "linux", "windows", "macos", "freebsd" },
      modes = {
        {
          id = "anonymous",
          title = "Anonymous public mode",
          privacy_level = "none",
          recommended = false,
          one_tap = true,
          capabilities = { "check_updates", "external_links" },
        },
        {
          id = "mtproto",
          title = "MTProto mode (Recommended)",
          privacy_level = "account",
          recommended = true,
          one_tap = false,
          capabilities = {
            "check_updates",
            "download",
            "private_channels",
            "large_files",
            "resumable_download",
          },
        },
      },
      secret_refs = { "telegram.api_id", "telegram.api_hash", "telegram.session" },
      host_capabilities = {},
    }
  end,

  status = function(ctx)
    local has_id = ctx.has_secret("telegram.api_id")
    local has_hash = ctx.has_secret("telegram.api_hash")
    local has_session = ctx.has_secret("telegram.session")
    if has_id and has_hash and has_session then
      return {
        provider_id = "telegram",
        state = "ready",
        active_mode = "mtproto",
        identity_label = "MTProto authorized",
        capabilities = {
          "check_updates",
          "download",
          "private_channels",
          "large_files",
          "resumable_download",
        },
        secret_refs = {
          { secret_ref = "telegram.api_id", present = true },
          { secret_ref = "telegram.api_hash", present = true },
          { secret_ref = "telegram.session", present = true },
        },
      }
    end
    return {
      provider_id = "telegram",
      state = "ready",
      active_mode = "anonymous",
      identity_label = "anonymous (t.me/s/ preview)",
      capabilities = { "check_updates", "external_links" },
      secret_refs = {
        { secret_ref = "telegram.api_id", present = has_id },
        { secret_ref = "telegram.api_hash", present = has_hash },
        { secret_ref = "telegram.session", present = has_session },
      },
    }
  end,

  start = function(mode)
    local selected = mode or "mtproto"
    if selected == "anonymous" then
      return {
        kind = "done",
        step_id = "telegram.anonymous.done",
        title = "Telegram anonymous mode ready",
        body = "Public channels can be tracked via https://t.me/s/<channel> without login. Direct Telegram attachment downloads require MTProto mode (Recommended).",
        active_mode = "anonymous",
        identity_label = "anonymous (t.me/s/ preview)",
        capabilities = { "check_updates", "external_links" },
        actions = {
          { id = "done", label = "Done", style = "primary" },
        },
      }
    end
    if selected == "mtproto" then
      return {
        step = mtproto_credentials_form(),
        session_state = { stage = "mtproto_credentials" },
      }
    end
    return {
      kind = "error",
      step_id = "telegram.mode.error",
      title = "Unsupported Telegram mode",
      error = {
        code = "unsupported_mode",
        message = "Unknown setup mode: " .. tostring(selected),
        recoverable = true,
        fallback_mode = "mtproto",
      },
      actions = {
        { id = "retry", label = "Use MTProto mode (Recommended)", style = "primary" },
      },
    }
  end,

  submit = function(input, ctx)
    local stored_id = type(input) == "table"
      and type(input.stored_secrets) == "table"
      and input.stored_secrets["telegram.api_id"]
    local stored_hash = type(input) == "table"
      and type(input.stored_secrets) == "table"
      and input.stored_secrets["telegram.api_hash"]
    if not stored_id and ctx ~= nil then
      stored_id = ctx.has_secret("telegram.api_id")
    end
    if not stored_hash and ctx ~= nil then
      stored_hash = ctx.has_secret("telegram.api_hash")
    end
    if not stored_id or not stored_hash then
      return {
        step = {
          kind = "error",
          step_id = "telegram.mtproto.missing",
          title = "API credentials required",
          error = {
            code = "secret_missing",
            message = "Both api_id and api_hash from https://my.telegram.org/apps are required.",
            recoverable = true,
            fallback_mode = "mtproto",
          },
          actions = {
            { id = "retry", label = "Try again", style = "primary" },
          },
        },
        session_state = { stage = "mtproto_credentials" },
      }
    end
    return {
      kind = "done",
      step_id = "telegram.mtproto.credentials_saved",
      title = "Telegram API credentials saved",
      body = "Your personal api_id and api_hash are stored locally. Complete phone login via telegram.auth.start_phone to enable direct MTProto downloads.",
      active_mode = "mtproto",
      identity_label = "API credentials stored",
      capabilities = {
        "check_updates",
        "download",
        "private_channels",
        "large_files",
        "resumable_download",
      },
      actions = {
        { id = "done", label = "Done", style = "primary" },
      },
    }
  end,

  on_error = function(err, ctx)
    if type(err) ~= "table" or type(ctx) ~= "table" then
      return nil
    end
    if err.kind == "auth_required" or err.kind == "rate_limited" or err.kind == "forbidden" then
      return {
        schema_version = 1,
        code = "telegram.mtproto_required",
        severity = "warning",
        title = {
          ["zh-Hans"] = "需要配置 Telegram MTProto 模式（推荐）",
          ["zh-Hant"] = "需要設定 Telegram MTProto 模式（推薦）",
          ["en-US"] = "Configure Telegram MTProto mode (Recommended)",
        },
        message = {
          ["zh-Hans"] = "请前往 https://my.telegram.org/apps 登录自己的 Telegram 账号，在 API development tools 中申请个人 api_id 和 api_hash 并填写，再完成手机号登录（凭证仅本地加密保存，不内置共享密钥）。",
          ["zh-Hant"] = "請前往 https://my.telegram.org/apps 登入自己的 Telegram 帳號，在 API development tools 中申請個人 api_id 與 api_hash 並填寫，再完成手機號碼登入（憑證僅本機加密儲存，不內建共用金鑰）。",
          ["en-US"] = "Open https://my.telegram.org/apps, sign in with your Telegram phone number, create an app under API development tools to get your own api_id and api_hash, then sign in with MTProto mode (Recommended). Credentials are stored locally and never shared.",
        },
        links = {
          {
            label = {
              ["zh-Hans"] = "前往 my.telegram.org 申请个人 api_id / api_hash",
              ["zh-Hant"] = "前往 my.telegram.org 申請個人 api_id / api_hash",
              ["en-US"] = "Get your own api_id & api_hash at my.telegram.org",
            },
            url = "https://my.telegram.org/apps",
          },
        },
        actions = {},
      }
    end
    return nil
  end,
}
