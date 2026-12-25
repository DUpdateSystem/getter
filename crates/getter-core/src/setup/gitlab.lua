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
        help_url = "https://docs.gitlab.com/api/releases/",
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
}
