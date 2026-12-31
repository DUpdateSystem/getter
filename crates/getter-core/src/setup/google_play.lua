local function account_step()
  return {
    kind = "oauth_or_web",
    step_id = "google_play.account.web",
    title = "Sign in with Google",
    body = "Opens EmbeddedSetup inside the host WebView. The AAS token stays in host SecretStore.",
    url = "https://accounts.google.com/EmbeddedSetup",
    capability = "play.webview_login",
    secret_ref = "google_play.aas_token",
    capture_hint = "oauth_token",
    actions = {
      { id = "complete", label = "Finish sign-in", style = "primary" },
      { id = "back", label = "Use anonymous", style = "secondary" },
    },
  }
end

local function dispenser_step()
  return {
    kind = "form",
    step_id = "google_play.dispenser.form",
    title = "Token dispenser (advanced)",
    body = "Third-party dispensers share accounts, may expire frequently, and cannot download paid apps.",
    fields = {
      {
        id = "dispenser_url",
        label = "Dispenser URL",
        kind = "text",
        required = true,
        placeholder = "https://...",
        pattern = "^https://",
      },
    },
    actions = {
      { id = "save", label = "Save dispenser", style = "primary" },
    },
  }
end

return {
  describe = function()
    return {
      provider_id = "google_play",
      display_name = "Google Play",
      platforms = { "android" },
      modes = {
        {
          id = "anonymous",
          title = "Anonymous checkin",
          privacy_level = "anonymous",
          recommended = true,
          one_tap = true,
          capabilities = { "check_updates", "download_free" },
        },
        {
          id = "dispenser",
          title = "Token dispenser",
          privacy_level = "anonymous",
          recommended = false,
          one_tap = false,
          capabilities = { "check_updates", "download_free" },
          risk_note = "Shared third-party accounts are unreliable and cannot fetch paid apps.",
        },
        {
          id = "account",
          title = "Google account",
          privacy_level = "account",
          recommended = false,
          one_tap = false,
          capabilities = { "check_updates", "download_free", "download_paid" },
          risk_note = "Signs in via host WebView EmbeddedSetup; AAS token stays in SecretStore.",
        },
      },
      secret_refs = { "google_play.aas_token" },
      host_capabilities = { "play.anonymous_checkin", "play.webview_login" },
    }
  end,

  status = function(ctx)
    if ctx.has_secret("google_play.aas_token") then
      return {
        provider_id = "google_play",
        state = "ready",
        active_mode = "account",
        identity_label = "AAS token stored",
        capabilities = { "check_updates", "download_free", "download_paid" },
        secret_refs = { { secret_ref = "google_play.aas_token", present = true } },
      }
    end
    if ctx.has_capability("play.anonymous_checkin") then
      return {
        provider_id = "google_play",
        state = "unconfigured",
        capabilities = { "check_updates", "download_free" },
        secret_refs = { { secret_ref = "google_play.aas_token", present = false } },
        message = "Anonymous gplayapi 4 checkin is available on this host.",
      }
    end
    return {
      provider_id = "google_play",
      state = "unavailable",
      capabilities = {},
      secret_refs = { { secret_ref = "google_play.aas_token", present = false } },
      message = "Requires the Android Google Play bridge (play.anonymous_checkin).",
    }
  end,

  start = function(mode, ctx)
    local selected = mode or "anonymous"
    if selected == "anonymous" then
      if ctx.has_capability("play.anonymous_checkin") then
        local result = ctx.run_action("play.anonymous_checkin")
        if type(result) == "table" and result.ok == true then
          return {
            kind = "done",
            step_id = "google_play.anonymous.done",
            title = "Google Play anonymous ready",
            body = "Anonymous gplayapi session is active.",
            active_mode = "anonymous",
            identity_label = result.identity_label or "anonymous",
            capabilities = { "check_updates", "download_free" },
            actions = {
              { id = "done", label = "Done", style = "primary" },
            },
          }
        end
        local msg = type(result) == "table" and result.message or "Anonymous checkin failed."
        return {
          step = {
            kind = "error",
            step_id = "google_play.anonymous.error",
            title = "Anonymous checkin failed",
            body = msg,
            error = {
              code = "checkin_failed",
              message = msg,
              recoverable = true,
              fallback_mode = "account",
            },
            actions = {
              { id = "account", label = "Sign in with Google", style = "primary" },
              { id = "dispenser", label = "Use dispenser", style = "secondary" },
            },
          },
          session_state = { stage = "anonymous_error" },
        }
      end
      return {
        step = {
          kind = "host_capability",
          step_id = "google_play.anonymous.capability",
          title = "Google Play bridge required",
          body = "Anonymous checkin requires the host play.anonymous_checkin capability.",
          capability = "play.anonymous_checkin",
          reason = "gplayapi 4.0.1 runs in the Android host adapter.",
          optional = false,
          actions = {
            { id = "retry", label = "Check bridge", style = "primary" },
            { id = "account", label = "Sign in with Google", style = "secondary" },
          },
        },
        session_state = { stage = "anonymous_capability" },
      }
    end

    if selected == "account" then
      return {
        step = account_step(),
        session_state = { stage = "account_web" },
      }
    end

    if selected == "dispenser" then
      return {
        step = dispenser_step(),
        session_state = { stage = "dispenser_form" },
      }
    end

    return {
      kind = "error",
      step_id = "google_play.mode.error",
      title = "Unsupported Google Play mode",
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
    local stage = (session.state or {}).stage or ""

    if input.action == "account" then
      return {
        step = account_step(),
        session_state = { stage = "account_web" },
      }
    end
    if input.action == "dispenser" then
      return {
        step = dispenser_step(),
        session_state = { stage = "dispenser_form" },
      }
    end

    if stage == "anonymous_capability" then
      if ctx ~= nil and ctx.has_capability("play.anonymous_checkin") then
        local result = ctx.run_action("play.anonymous_checkin")
        if type(result) == "table" and result.ok == true then
          return {
            kind = "done",
            step_id = "google_play.anonymous.done",
            title = "Google Play anonymous ready",
            body = "Anonymous gplayapi session is active.",
            active_mode = "anonymous",
            identity_label = result.identity_label or "anonymous",
            capabilities = { "check_updates", "download_free" },
            actions = {
              { id = "done", label = "Done", style = "primary" },
            },
          }
        end
      end
      return {
        step = {
          kind = "error",
          step_id = "google_play.capability.unavailable",
          title = "Google Play bridge unavailable",
          body = "This host does not provide play.anonymous_checkin yet.",
          error = {
            code = "capability_unavailable",
            message = "play.anonymous_checkin is not available on this host.",
            recoverable = true,
            fallback_mode = "account",
          },
          actions = {
            { id = "account", label = "Sign in with Google", style = "primary" },
            { id = "dispenser", label = "Use dispenser", style = "secondary" },
          },
        },
        session_state = { stage = "anonymous_error" },
      }
    end

    if stage == "account_web" then
      if ctx ~= nil and ctx.has_secret("google_play.aas_token") then
        return {
          kind = "done",
          step_id = "google_play.account.done",
          title = "Google Play signed in",
          body = "AAS token is stored in the host SecretStore.",
          active_mode = "account",
          identity_label = "AAS token stored",
          capabilities = { "check_updates", "download_free", "download_paid" },
          actions = {
            { id = "done", label = "Done", style = "primary" },
          },
        }
      end
      return {
        step = {
          kind = "error",
          step_id = "google_play.account.error",
          title = "Google sign-in incomplete",
          body = "No AAS token was captured by the host WebView.",
          error = {
            code = "oauth_incomplete",
            message = "google_play.aas_token was not stored.",
            recoverable = true,
            fallback_mode = "account",
          },
          actions = {
            { id = "account", label = "Retry sign-in", style = "primary" },
          },
        },
        session_state = { stage = "account_web" },
      }
    end

    if stage == "dispenser_form" then
      local url = input.dispenser_url
      if type(url) ~= "string" or url == "" or string.sub(url, 1, 8) ~= "https://" then
        return {
          step = {
            kind = "error",
            step_id = "google_play.dispenser.invalid",
            title = "Invalid dispenser URL",
            body = "Enter an https:// URL for the dispenser endpoint.",
            error = {
              code = "invalid_url",
              message = "Dispenser URL must start with https://.",
              recoverable = true,
              fallback_mode = "dispenser",
            },
            actions = {
              { id = "dispenser", label = "Try again", style = "primary" },
            },
          },
          session_state = { stage = "dispenser_form" },
        }
      end
      return {
        kind = "done",
        step_id = "google_play.dispenser.done",
        title = "Dispenser configured",
        body = "Dispenser endpoint saved as a non-secret preference.",
        active_mode = "dispenser",
        identity_label = "dispenser configured",
        capabilities = { "check_updates", "download_free" },
        preferences = { dispenser_url = url },
        actions = {
          { id = "done", label = "Done", style = "primary" },
        },
      }
    end

    return {
      step = account_step(),
      session_state = { stage = "account_web" },
    }
  end,
}
