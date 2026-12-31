return {
  describe = function()
    return {
      provider_id = "nix",
      display_name = "Nix",
      platforms = { "linux", "macos" },
      modes = {
        {
          id = "local_db",
          title = "Direct local database",
          privacy_level = "none",
          recommended = true,
          one_tap = true,
          capabilities = { "check_updates", "install" },
        },
      },
      secret_refs = {},
      host_capabilities = {},
    }
  end,

  status = function()
    return {
      provider_id = "nix",
      state = "ready",
      active_mode = "local_db",
      identity_label = "rootless-db",
      capabilities = { "check_updates", "install" },
      secret_refs = {},
    }
  end,

  start = function(mode)
    local selected = mode or "local_db"
    if selected ~= "local_db" then
      return {
        kind = "error",
        step_id = "nix.mode.error",
        title = "Unsupported Nix mode",
        error = {
          code = "unsupported_mode",
          message = "Unknown setup mode: " .. tostring(selected),
          recoverable = true,
          fallback_mode = "local_db",
        },
        actions = {
          { id = "retry", label = "Use direct local database", style = "primary" },
        },
      }
    end
    return {
      kind = "done",
      step_id = "nix.local_db.done",
      title = "Nix ready",
      body = "Reads Nix profile manifest.json files directly without root on Linux and macOS.",
      active_mode = "local_db",
      identity_label = "rootless-db",
      capabilities = { "check_updates", "install" },
      actions = {
        { id = "done", label = "Done", style = "primary" },
      },
    }
  end,

  submit = function()
    return {
      kind = "done",
      step_id = "nix.local_db.done",
      title = "Nix ready",
      body = "Reads Nix profile manifest.json files directly without root on Linux and macOS.",
      active_mode = "local_db",
      identity_label = "rootless-db",
      capabilities = { "check_updates", "install" },
      actions = {
        { id = "done", label = "Done", style = "primary" },
      },
    }
  end,
}
