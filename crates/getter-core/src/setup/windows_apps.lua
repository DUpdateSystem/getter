return {
  describe = function()
    return {
      provider_id = "windows_apps",
      display_name = "Windows Apps",
      platforms = { "windows" },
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
      provider_id = "windows_apps",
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
        step_id = "windows_apps.mode.error",
        title = "Unsupported Windows Apps mode",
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
      step_id = "windows_apps.anonymous.done",
      title = "Windows Apps ready",
      body = "Reads installed Windows Registry Uninstall keys and MSIX/Appx manifests directly without elevation.",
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
      step_id = "windows_apps.anonymous.done",
      title = "Windows Apps ready",
      body = "Reads installed Windows Registry Uninstall keys and MSIX/Appx manifests directly without elevation.",
      active_mode = "anonymous",
      identity_label = "zero-config",
      capabilities = { "check_updates" },
      actions = {
        { id = "done", label = "Done", style = "primary" },
      },
    }
  end,
}
