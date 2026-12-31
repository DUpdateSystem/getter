return {
  describe = function()
    return {
      provider_id = "izzyondroid",
      display_name = "IzzyOnDroid",
      platforms = { "android" },
      modes = {
        {
          id = "anonymous",
          title = "No account",
          privacy_level = "none",
          recommended = true,
          one_tap = true,
          capabilities = { "check_updates", "download" },
        },
      },
      secret_refs = {},
      host_capabilities = {},
    }
  end,

  status = function()
    return {
      provider_id = "izzyondroid",
      state = "ready",
      active_mode = "anonymous",
      identity_label = "zero-config",
      capabilities = { "check_updates", "download" },
      secret_refs = {},
    }
  end,

  start = function(mode)
    local selected = mode or "anonymous"
    if selected ~= "anonymous" then
      return {
        kind = "error",
        step_id = "izzyondroid.mode.error",
        title = "Unsupported IzzyOnDroid mode",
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
    end
    return {
      kind = "done",
      step_id = "izzyondroid.anonymous.done",
      title = "IzzyOnDroid ready",
      body = "IzzyOnDroid uses the signed index with no account required.",
      active_mode = "anonymous",
      identity_label = "zero-config",
      capabilities = { "check_updates", "download" },
      actions = {
        { id = "done", label = "Done", style = "primary" },
      },
    }
  end,

  submit = function()
    return {
      kind = "done",
      step_id = "izzyondroid.anonymous.done",
      title = "IzzyOnDroid ready",
      body = "IzzyOnDroid uses the signed index with no account required.",
      active_mode = "anonymous",
      identity_label = "zero-config",
      capabilities = { "check_updates", "download" },
      actions = {
        { id = "done", label = "Done", style = "primary" },
      },
    }
  end,
}
