return {
  describe = function()
    return {
      provider_id = "macos_apps",
      display_name = "macOS Apps",
      platforms = { "macos" },
      modes = {
        {
          id = "anonymous",
          title = "Local database (no account)",
          privacy_level = "none",
          recommended = true,
          one_tap = true,
          capabilities = { "check_updates" },
        },
      },
      secret_refs = {},
      host_capabilities = {},
    }
  end,

  status = function()
    return {
      provider_id = "macos_apps",
      state = "ready",
      active_mode = "anonymous",
      identity_label = "zero-config",
      capabilities = { "check_updates" },
      secret_refs = {},
    }
  end,

  start = function(mode)
    local selected = mode or "anonymous"
    if selected ~= "anonymous" then
      return {
        kind = "error",
        step_id = "macos_apps.mode.error",
        title = "Unsupported macOS Apps mode",
        error = {
          code = "unsupported_mode",
          message = "Unknown setup mode: " .. tostring(selected),
          recoverable = true,
          fallback_mode = "anonymous",
        },
        actions = {
          { id = "retry", label = "Use local database", style = "primary" },
        },
      }
    end
    return {
      kind = "done",
      step_id = "macos_apps.anonymous.done",
      title = "macOS Apps ready",
      body = "Reads /Applications and ~/Applications Info.plist bundles directly without elevation.",
      active_mode = "anonymous",
      identity_label = "zero-config",
      capabilities = { "check_updates" },
      actions = {
        { id = "done", label = "Done", style = "primary" },
      },
    }
  end,

  submit = function()
    return {
      kind = "done",
      step_id = "macos_apps.anonymous.done",
      title = "macOS Apps ready",
      body = "Reads /Applications and ~/Applications Info.plist bundles directly without elevation.",
      active_mode = "anonymous",
      identity_label = "zero-config",
      capabilities = { "check_updates" },
      actions = {
        { id = "done", label = "Done", style = "primary" },
      },
    }
  end,
}
