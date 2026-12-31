return {
  describe = function()
    return {
      provider_id = "apk",
      display_name = "APK (Alpine)",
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
      provider_id = "apk",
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
        step_id = "apk.mode.error",
        title = "Unsupported APK (Alpine) mode",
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
      step_id = "apk.local_db.done",
      title = "APK (Alpine) ready",
      body = "Reads /lib/apk/db/installed and APKINDEX archives directly without root. Privilege escalation is only requested on install or upgrade if needed.",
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
      step_id = "apk.local_db.done",
      title = "APK (Alpine) ready",
      body = "Reads /lib/apk/db/installed and APKINDEX archives directly without root. Privilege escalation is only requested on install or upgrade if needed.",
      active_mode = "local_db",
      identity_label = "rootless-db",
      capabilities = { "check_updates", "install" },
      actions = {
        { id = "done", label = "Done", style = "primary" },
      },
    }
  end,
}
