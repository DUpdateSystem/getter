local function token_form()
  return {
    kind = "form",
    step_id = "savannah.token.form",
    title = "Savannah / Savane token",
    body = "Optional access token for private self-hosted Savane instances. Public GNU Savannah releases need no account.",
    fields = {
      {
        id = "token",
        label = "Access Token",
        kind = "secret",
        required = true,
        secret_ref = "savannah.token",
        placeholder = "savane access token...",
        help_url = "https://savannah.gnu.org/",
      },
    },
    actions = { { id = "save", label = "Save token", style = "primary" } },
  }
end

return {
  describe = function()
    return {
      provider_id = "savannah",
      display_name = "GNU Savannah",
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
          title = "Savane token",
          privacy_level = "account",
          recommended = false,
          one_tap = false,
          capabilities = { "check_updates", "download", "private_repos" },
        },
      },
      secret_refs = { "savannah.token" },
      host_capabilities = {},
    }
  end,

  status = function(ctx)
    local has_token = ctx.has_secret("savannah.token")
    return {
      provider_id = "savannah",
      state = "ready",
      active_mode = has_token and "token" or "anonymous",
      identity_label = has_token and "token stored" or "anonymous",
      capabilities = has_token and { "check_updates", "download", "private_repos" }
        or { "check_updates", "download" },
      secret_refs = { { secret_ref = "savannah.token", present = has_token } },
    }
  end,

  start = function(mode)
    local selected = mode or "anonymous"
    if selected == "anonymous" then
      return {
        kind = "done",
        step_id = "savannah.anonymous.done",
        title = "GNU Savannah ready",
        body = "Public GNU Savannah and Savane releases work without an account.",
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
      step_id = "savannah.mode.error",
      title = "Unsupported Savannah mode",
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
      stored = ctx.has_secret("savannah.token")
    end
    if not stored then
      return {
        step = {
          kind = "error",
          step_id = "savannah.token.missing",
          title = "Token required",
          error = {
            code = "secret_missing",
            message = "Savannah / Savane token was not stored.",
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
      step_id = "savannah.token.done",
      title = "Savannah token saved",
      body = "Token is stored in the host SecretStore.",
      active_mode = "token",
      identity_label = "token stored",
      capabilities = { "check_updates", "download", "private_repos" },
      actions = { { id = "done", label = "Done", style = "primary" } },
    }
  end,
}
