return {
  describe = function()
    return {
      provider_id = "ourproject",
      display_name = "Ourproject.org",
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
      provider_id = "ourproject",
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
        step_id = "ourproject.anonymous.done",
        title = "Ourproject.org ready",
        body = "Public Ourproject.org FusionForge releases work without an account.",
        active_mode = "anonymous",
        identity_label = "anonymous",
        capabilities = { "check_updates", "download" },
        actions = { { id = "done", label = "Done", style = "primary" } },
      }
    end
    return {
      kind = "error",
      step_id = "ourproject.mode.error",
      title = "Unsupported Ourproject.org mode",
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
      step_id = "ourproject.anonymous.done",
      title = "Ourproject.org ready",
      body = "Public Ourproject.org FusionForge releases work without an account.",
      active_mode = "anonymous",
      identity_label = "anonymous",
      capabilities = { "check_updates", "download" },
      actions = { { id = "done", label = "Done", style = "primary" } },
    }
  end,
}
