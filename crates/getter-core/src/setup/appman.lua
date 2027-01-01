return {
  describe = function()
    return {
      provider_id = "appman",
      display_name = "AppMan / AM",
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
      provider_id = "appman",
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
        step_id = "appman.mode.error",
        title = "Unsupported AppMan / AM mode",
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
      step_id = "appman.local_db.done",
      title = "AppMan / AM ready",
      body = "Reads AppMan / AM installed directories and portable-linux-apps metadata directly without root. Supports rootless appman install and upgrade.",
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
      step_id = "appman.local_db.done",
      title = "AppMan / AM ready",
      body = "Reads AppMan / AM installed directories and portable-linux-apps metadata directly without root. Supports rootless appman install and upgrade.",
      active_mode = "local_db",
      identity_label = "rootless-db",
      capabilities = { "check_updates", "install" },
      actions = {
        { id = "done", label = "Done", style = "primary" },
      },
    }
  end,
}
