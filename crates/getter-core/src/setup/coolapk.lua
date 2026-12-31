local function safe_masked(result)
  if type(result) == "table" and type(result.masked_id) == "string" and result.masked_id ~= "" then
    return result.masked_id
  end
  return "guest"
end

local function make_done(masked_id, probe_note)
  local body = "Anonymous guest identity is ready (" .. masked_id .. ")."
  if type(probe_note) == "string" and probe_note ~= "" then
    body = body .. " " .. probe_note
  end
  return {
    kind = "done",
    step_id = "coolapk.anonymous.done",
    title = "CoolApk anonymous ready",
    body = body,
    active_mode = "anonymous",
    identity_label = masked_id,
    capabilities = { "check_updates", "download", "version_history" },
    actions = {
      { id = "done", label = "Done", style = "primary" },
    },
  }
end

local function make_fallback_choice(reason)
  return {
    kind = "choice",
    step_id = "coolapk.fallback.choice",
    title = "Choose CoolApk fallback sign-in",
    body = reason
      or "Anonymous access is active by default. Choose a fallback only if rate-limited.",
    choices = {
      {
        id = "cookie",
        label = "Paste Cookie",
        description = "Stores your CoolApk session cookie in the host SecretStore.",
        privacy_level = "account",
        recommended = true,
      },
      {
        id = "web_login",
        label = "WebView Login",
        description = "Opens CoolApk login inside the host WebView.",
        privacy_level = "account",
        recommended = false,
      },
    },
    actions = {
      { id = "continue", label = "Continue", style = "primary" },
      { id = "retry_anonymous", label = "Retry anonymous", style = "secondary" },
    },
  }
end

local function make_cookie_form()
  return {
    kind = "form",
    step_id = "coolapk.cookie.form",
    title = "Enter CoolApk cookie",
    body = "Your cookie is stored directly in the host SecretStore and never exposed to Lua.",
    fields = {
      {
        id = "cookie",
        label = "CoolApk Cookie",
        kind = "secret",
        required = true,
        secret_ref = "coolapk.cookie",
        placeholder = "uid=...; username=...; token=...",
      },
    },
    actions = {
      { id = "save", label = "Save cookie", style = "primary" },
      { id = "back", label = "Back", style = "secondary" },
    },
  }
end

local function make_web_login()
  return {
    kind = "oauth_or_web",
    step_id = "coolapk.web_login",
    title = "Sign in to CoolApk",
    body = "Complete sign-in in the host WebView. Only the resulting cookie is saved to SecretStore.",
    url = "https://www.coolapk.com",
    capability = "coolapk.web_login",
    secret_ref = "coolapk.cookie",
    capture_hint = "cookie:token",
    actions = {
      { id = "complete", label = "I signed in", style = "primary" },
      { id = "back", label = "Back", style = "secondary" },
    },
  }
end

local function handle_fallback_choice(input)
  local selected = input.choice or input.mode
  if input.action == "retry_anonymous" or selected == "anonymous" then
    return nil, "retry_anonymous"
  end
  if selected == "cookie" then
    return {
      step = make_cookie_form(),
      session_state = { stage = "cookie_form" },
    },
      nil
  end
  if selected == "web_login" then
    return {
      step = make_web_login(),
      session_state = { stage = "web_login" },
    },
      nil
  end
  return {
    step = {
      kind = "error",
      step_id = "coolapk.choice.error",
      title = "Invalid fallback option",
      body = "Select either cookie or web_login.",
      error = {
        code = "invalid_choice",
        message = "Unsupported CoolApk fallback option.",
        recoverable = true,
        fallback_mode = "fallback",
      },
      actions = {
        { id = "back", label = "Back", style = "primary" },
      },
    },
    session_state = { stage = "fallback_choice" },
  },
    nil
end

return {
  describe = function()
    return {
      provider_id = "coolapk",
      display_name = "CoolApk",
      platforms = { "android" },
      modes = {
        {
          id = "anonymous",
          title = "Anonymous guest",
          privacy_level = "anonymous",
          recommended = true,
          one_tap = true,
          capabilities = { "check_updates", "download", "version_history" },
        },
        {
          id = "fallback",
          title = "Fallback sign-in",
          privacy_level = "account",
          recommended = false,
          one_tap = false,
          capabilities = { "check_updates", "download", "version_history" },
          risk_note = "Optional account cookie stored in host SecretStore for rate-limit fallback.",
        },
        {
          id = "cookie",
          title = "Session cookie",
          privacy_level = "account",
          recommended = false,
          one_tap = false,
          capabilities = { "check_updates", "download", "version_history" },
          risk_note = "Account cookie is stored only in the host SecretStore.",
        },
        {
          id = "web_login",
          title = "WebView login",
          privacy_level = "account",
          recommended = false,
          one_tap = false,
          capabilities = { "check_updates", "download", "version_history" },
          risk_note = "Uses the host WebView to obtain a CoolApk session cookie.",
        },
      },
      secret_refs = { "coolapk.cookie" },
      host_capabilities = { "coolapk.web_login" },
    }
  end,

  status = function(ctx)
    local has_cookie = ctx.has_secret("coolapk.cookie")
    local dev = ctx.run_action("coolapk.guest_device_status")
    local device_ready = type(dev) == "table" and dev.ready == true
    local masked_id = device_ready and safe_masked(dev) or nil

    if has_cookie then
      local label = "cookie stored"
      if masked_id ~= nil then
        label = label .. " (" .. masked_id .. ")"
      end
      return {
        provider_id = "coolapk",
        state = "ready",
        active_mode = "cookie",
        identity_label = label,
        capabilities = { "check_updates", "download", "version_history" },
        secret_refs = { { secret_ref = "coolapk.cookie", present = true } },
      }
    end

    if device_ready then
      return {
        provider_id = "coolapk",
        state = "ready",
        active_mode = "anonymous",
        identity_label = masked_id,
        capabilities = { "check_updates", "download", "version_history" },
        secret_refs = { { secret_ref = "coolapk.cookie", present = false } },
      }
    end

    return {
      provider_id = "coolapk",
      state = "unconfigured",
      capabilities = { "check_updates", "download", "version_history" },
      secret_refs = { { secret_ref = "coolapk.cookie", present = false } },
      message = "One-tap anonymous setup generates a local guest device identity.",
    }
  end,

  start = function(mode, ctx)
    local selected = mode or "anonymous"
    if selected == "anonymous" then
      local dev = ctx.run_action("coolapk.ensure_guest_device")
      if type(dev) ~= "table" or dev.ok ~= true then
        local msg = type(dev) == "table" and dev.message or "Failed to create guest identity."
        return {
          step = {
            kind = "error",
            step_id = "coolapk.anonymous.error",
            title = "CoolApk anonymous setup failed",
            body = msg,
            error = {
              code = "guest_device_failed",
              message = msg,
              recoverable = true,
              fallback_mode = "fallback",
            },
            actions = {
              { id = "fallback", label = "Use fallback sign-in", style = "primary" },
            },
          },
          session_state = { stage = "error" },
        }
      end
      local masked = safe_masked(dev)
      local probe = ctx.run_action("coolapk.probe")
      if type(probe) == "table" and probe.ok == false then
        local msg = probe.message or "Anonymous probe failed."
        return {
          step = make_fallback_choice(msg),
          session_state = { stage = "fallback_choice" },
        }
      end
      local note = nil
      if type(probe) == "table" and probe.probe == "offline_skipped" then
        note = "Connectivity probe skipped offline."
      end
      return make_done(masked, note)
    end

    if selected == "fallback" then
      return {
        step = make_fallback_choice(nil),
        session_state = { stage = "fallback_choice" },
      }
    end

    if selected == "cookie" then
      return {
        step = make_cookie_form(),
        session_state = { stage = "cookie_form" },
      }
    end

    if selected == "web_login" then
      return {
        step = make_web_login(),
        session_state = { stage = "web_login" },
      }
    end

    return {
      kind = "error",
      step_id = "coolapk.mode.error",
      title = "Unsupported CoolApk mode",
      error = {
        code = "unsupported_mode",
        message = "Unknown setup mode: " .. tostring(selected),
        recoverable = true,
        fallback_mode = "anonymous",
      },
      actions = {
        { id = "retry", label = "Back", style = "primary" },
      },
    }
  end,

  submit = function(session, input, ctx)
    local state = session.state or {}
    local stage = state.stage or ""

    if stage == "fallback_choice" or stage == "error" then
      local next_res, action = handle_fallback_choice(input)
      if action == "retry_anonymous" then
        local dev = ctx.run_action("coolapk.ensure_guest_device")
        if type(dev) == "table" and dev.ok == true then
          return make_done(safe_masked(dev), nil)
        end
        return make_fallback_choice("Anonymous retry failed.")
      end
      return next_res
    end

    if stage == "cookie_form" then
      if input.action == "back" then
        return {
          step = make_fallback_choice(nil),
          session_state = { stage = "fallback_choice" },
        }
      end
      local cookie = input.cookie
      local stored = type(cookie) == "table" and cookie.present == true
      if not stored and ctx ~= nil then
        stored = ctx.has_secret("coolapk.cookie")
      end
      if not stored then
        return {
          step = {
            kind = "error",
            step_id = "coolapk.cookie.missing",
            title = "Cookie required",
            body = "Please provide a non-empty CoolApk cookie.",
            error = {
              code = "secret_missing",
              message = "CoolApk cookie was not stored.",
              recoverable = true,
              fallback_mode = "cookie",
            },
            actions = {
              { id = "retry", label = "Try again", style = "primary" },
            },
          },
          session_state = { stage = "cookie_form" },
        }
      end
      return {
        kind = "done",
        step_id = "coolapk.cookie.done",
        title = "CoolApk cookie saved",
        body = "CoolApk fallback cookie is stored in the host SecretStore.",
        active_mode = "cookie",
        identity_label = "cookie stored",
        capabilities = { "check_updates", "download", "version_history" },
        actions = {
          { id = "done", label = "Done", style = "primary" },
        },
      }
    end

    if stage == "web_login" then
      if input.action == "back" then
        return {
          step = make_fallback_choice(nil),
          session_state = { stage = "fallback_choice" },
        }
      end
      if ctx ~= nil and ctx.has_secret("coolapk.cookie") then
        return {
          kind = "done",
          step_id = "coolapk.web_login.done",
          title = "CoolApk sign-in saved",
          body = "CoolApk session cookie is stored in the host SecretStore.",
          active_mode = "web_login",
          identity_label = "cookie stored",
          capabilities = { "check_updates", "download", "version_history" },
          actions = {
            { id = "done", label = "Done", style = "primary" },
          },
        }
      end
      return {
        step = {
          kind = "error",
          step_id = "coolapk.web_login.error",
          title = "WebView sign-in incomplete",
          body = "No CoolApk session cookie was captured. You can paste a cookie instead.",
          error = {
            code = "web_login_incomplete",
            message = "Host WebView did not supply a CoolApk cookie.",
            recoverable = true,
            fallback_mode = "cookie",
          },
          actions = {
            { id = "fallback", label = "Choose fallback", style = "primary" },
          },
        },
        session_state = { stage = "fallback_choice" },
      }
    end

    return {
      step = make_fallback_choice(nil),
      session_state = { stage = "fallback_choice" },
    }
  end,

  reset = function(ctx)
    return ctx.run_action("coolapk.reset_guest_device")
  end,
}
