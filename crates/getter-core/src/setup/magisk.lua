local function readonly_done(message)
  return {
    kind = "done",
    step_id = "magisk.readonly.done",
    title = "Read-only mode",
    body = message or "No root manager detected. Latest versions are shown without local install.",
    active_mode = "root",
    identity_label = "read-only (no root)",
    capabilities = { "check_updates" },
    actions = {
      { id = "done", label = "Done", style = "primary" },
    },
  }
end

local function detected_done(manager)
  return {
    kind = "done",
    step_id = "magisk.root.done",
    title = "Root module manager ready",
    body = "Detected module manager: " .. manager .. ".",
    active_mode = "root",
    identity_label = manager,
    capabilities = { "check_updates", "installed_version", "install_module" },
    actions = {
      { id = "done", label = "Done", style = "primary" },
    },
  }
end

return {
  describe = function()
    return {
      provider_id = "magisk",
      display_name = "Magisk / KernelSU / APatch",
      platforms = { "android" },
      modes = {
        {
          id = "root",
          title = "Detect root manager",
          privacy_level = "none",
          recommended = true,
          one_tap = true,
          capabilities = { "check_updates", "installed_version", "install_module" },
        },
      },
      secret_refs = {},
      host_capabilities = { "root.detect_module_manager" },
    }
  end,

  status = function(ctx)
    if ctx.has_capability("root.detect_module_manager") then
      local res = ctx.run_action("root.detect_module_manager")
      if type(res) == "table" and res.detected == true and type(res.manager) == "string" then
        return {
          provider_id = "magisk",
          state = "ready",
          active_mode = "root",
          identity_label = res.manager,
          capabilities = { "check_updates", "installed_version", "install_module" },
          secret_refs = {},
        }
      end
    end
    return {
      provider_id = "magisk",
      state = "needs_root",
      active_mode = "root",
      identity_label = "read-only (no root)",
      capabilities = { "check_updates" },
      secret_refs = {},
      message = "Grant root access to read installed modules and install updates.",
    }
  end,

  start = function(mode, ctx)
    local selected = mode or "root"
    if selected ~= "root" then
      return {
        kind = "error",
        step_id = "magisk.mode.error",
        title = "Unsupported module manager mode",
        error = {
          code = "unsupported_mode",
          message = "Unknown setup mode: " .. tostring(selected),
          recoverable = true,
          fallback_mode = "root",
        },
        actions = {
          { id = "retry", label = "Back", style = "primary" },
        },
      }
    end
    if ctx.has_capability("root.detect_module_manager") then
      local res = ctx.run_action("root.detect_module_manager")
      if type(res) == "table" and res.detected == true and type(res.manager) == "string" then
        return detected_done(res.manager)
      end
      return readonly_done("Root check completed: no supported module manager detected.")
    end
    return {
      step = {
        kind = "host_capability",
        step_id = "magisk.root.capability",
        title = "Root access optional",
        body = "Detecting Magisk, KernelSU, or APatch requires host root access.",
        capability = "root.detect_module_manager",
        reason = "Reads /data/adb/modules_update and /data/adb/modules via the host.",
        optional = true,
        actions = {
          { id = "detect", label = "Detect manager", style = "primary" },
          { id = "readonly", label = "Continue read-only", style = "secondary" },
        },
      },
      session_state = { stage = "root_capability" },
    }
  end,

  submit = function(_, input, ctx)
    if input.action == "readonly" or input.status == "denied" or input.status == "unavailable" then
      return readonly_done(nil)
    end
    if ctx ~= nil and ctx.has_capability("root.detect_module_manager") then
      local res = ctx.run_action("root.detect_module_manager")
      if type(res) == "table" and res.detected == true and type(res.manager) == "string" then
        return detected_done(res.manager)
      end
    end
    return readonly_done("No root manager capability available; continuing in read-only mode.")
  end,
}
