return {
  describe = function()
    return {
      provider_id = "pacman",
      display_name = "Pacman (Arch)",
      platforms = { "linux" },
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
      provider_id = "pacman",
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
        step_id = "pacman.mode.error",
        title = "Unsupported Pacman (Arch) mode",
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
      step_id = "pacman.local_db.done",
      title = "Pacman (Arch) ready",
      body = "Reads /var/lib/pacman/local/*/desc and /var/lib/pacman/sync/*.db directly without root. Privilege escalation is only requested on install or upgrade if needed.",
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
      step_id = "pacman.local_db.done",
      title = "Pacman (Arch) ready",
      body = "Reads /var/lib/pacman/local/*/desc and /var/lib/pacman/sync/*.db directly without root. Privilege escalation is only requested on install or upgrade if needed.",
      active_mode = "local_db",
      identity_label = "rootless-db",
      capabilities = { "check_updates", "install" },
      actions = {
        { id = "done", label = "Done", style = "primary" },
      },
    }
  end,
}
