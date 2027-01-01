return {
  describe = function()
    return {
      provider_id = "launchpad",
      display_name = "Launchpad",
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
      },
      secret_refs = {},
      host_capabilities = {},
    }
  end,

  status = function()
    return {
      provider_id = "launchpad",
      state = "ready",
      active_mode = "anonymous",
      identity_label = "anonymous",
      capabilities = { "check_updates", "download" },
      secret_refs = {},
    }
  end,

  start = function(mode)
    local selected = mode or "anonymous"
    if selected == "anonymous" then
      return {
        kind = "done",
        step_id = "launchpad.anonymous.done",
        title = "Launchpad ready",
        body = "Public Launchpad project releases work without an account.",
        active_mode = "anonymous",
        identity_label = "anonymous",
        capabilities = { "check_updates", "download" },
        actions = { { id = "done", label = "Done", style = "primary" } },
      }
    end
    return {
      kind = "error",
      step_id = "launchpad.mode.error",
      title = "Unsupported Launchpad mode",
      error = {
        code = "unsupported_mode",
        message = "Unknown setup mode: " .. tostring(selected),
        recoverable = true,
        fallback_mode = "anonymous",
      },
      actions = { { id = "retry", label = "Use anonymous", style = "primary" } },
    }
  end,

  submit = function()
    return {
      kind = "done",
      step_id = "launchpad.anonymous.done",
      title = "Launchpad ready",
      body = "Public Launchpad project releases work without an account.",
      active_mode = "anonymous",
      identity_label = "anonymous",
      capabilities = { "check_updates", "download" },
      actions = { { id = "done", label = "Done", style = "primary" } },
    }
  end,
}
