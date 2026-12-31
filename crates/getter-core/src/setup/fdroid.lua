return {
  describe = function()
    return {
      provider_id = "fdroid",
      display_name = "F-Droid",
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
      provider_id = "fdroid",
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
        step_id = "fdroid.mode.error",
        title = "Unsupported F-Droid mode",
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
      step_id = "fdroid.anonymous.done",
      title = "F-Droid ready",
      body = "F-Droid uses the signed index v2 with no account required.",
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
      step_id = "fdroid.anonymous.done",
      title = "F-Droid ready",
      body = "F-Droid uses the signed index v2 with no account required.",
      active_mode = "anonymous",
      identity_label = "zero-config",
      capabilities = { "check_updates", "download" },
      actions = {
        { id = "done", label = "Done", style = "primary" },
      },
    }
  end,
}
