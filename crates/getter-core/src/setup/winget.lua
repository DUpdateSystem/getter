return {
  describe = function()
    return {
      provider_id = "winget",
      display_name = "WinGet",
      platforms = { "windows" },
      modes = {
        {
          id = "anonymous",
          title = "Local database (no account)",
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
      provider_id = "winget",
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
        step_id = "winget.mode.error",
        title = "Unsupported WinGet mode",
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
      step_id = "winget.anonymous.done",
      title = "WinGet ready",
      body = "Reads WinGet local SQLite databases directly without elevation; installs escalate via UAC only when needed.",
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
      step_id = "winget.anonymous.done",
      title = "WinGet ready",
      body = "Reads WinGet local SQLite databases directly without elevation; installs escalate via UAC only when needed.",
      active_mode = "anonymous",
      identity_label = "zero-config",
      capabilities = { "check_updates", "download" },
      actions = {
        { id = "done", label = "Done", style = "primary" },
      },
    }
  end,
}
