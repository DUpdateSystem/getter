local function https_credentials_form()
  return {
    kind = "form",
    step_id = "git.https.form",
    title = "Git HTTPS credentials",
    body = "Username and password or personal access token for private HTTPS Git remotes.",
    fields = {
      {
        id = "username",
        label = "Username",
        kind = "secret",
        required = false,
        secret_ref = "git.username",
        placeholder = "git or username",
      },
      {
        id = "password",
        label = "Password or token",
        kind = "secret",
        required = true,
        secret_ref = "git.password",
        placeholder = "password or PAT...",
      },
    },
    actions = {
      { id = "save", label = "Save credentials", style = "primary" },
    },
  }
end

local function ssh_key_form()
  return {
    kind = "form",
    step_id = "git.ssh.form",
    title = "Git SSH private key",
    body = "Import or paste a shared default OpenSSH / PEM private key (Ed25519, RSA, ECDSA) for ssh:// or git@host:owner/repo.git remotes. Individual repositories can also specify an isolated ssh_key_ref.",
    fields = {
      {
        id = "ssh_private_key",
        label = "SSH Private Key (PEM / OpenSSH)",
        kind = "secret",
        required = true,
        secret_ref = "git.ssh_key",
        placeholder = "-----BEGIN OPENSSH PRIVATE KEY-----",
      },
      {
        id = "ssh_passphrase",
        label = "Key passphrase (optional)",
        kind = "secret",
        required = false,
        secret_ref = "git.ssh_passphrase",
        placeholder = "Leave empty if key has no passphrase",
      },
    },
    actions = {
      { id = "save", label = "Import SSH key", style = "primary" },
    },
  }
end

return {
  describe = function()
    return {
      provider_id = "git",
      display_name = "Git (Tags)",
      platforms = { "android", "linux", "windows", "macos", "freebsd" },
      modes = {
        {
          id = "anonymous",
          title = "Public Git remote",
          privacy_level = "none",
          recommended = true,
          one_tap = true,
          capabilities = { "check_updates", "download" },
        },
        {
          id = "https_credentials",
          title = "HTTPS username & password",
          privacy_level = "account",
          recommended = false,
          one_tap = false,
          capabilities = { "check_updates", "download", "private_repos" },
        },
        {
          id = "ssh_key",
          title = "SSH private key",
          privacy_level = "account",
          recommended = false,
          one_tap = false,
          capabilities = { "check_updates", "download", "private_repos", "ssh_transport" },
        },
      },
      secret_refs = {
        "git.username",
        "git.password",
        "git.ssh_key",
        "git.ssh_passphrase",
      },
      host_capabilities = {},
    }
  end,

  status = function(ctx)
    local has_ssh = ctx.has_secret("git.ssh_key")
    local has_pass = ctx.has_secret("git.password")
    local has_user = ctx.has_secret("git.username")
    local has_passphrase = ctx.has_secret("git.ssh_passphrase")
    local refs = {
      { secret_ref = "git.username", present = has_user },
      { secret_ref = "git.password", present = has_pass },
      { secret_ref = "git.ssh_key", present = has_ssh },
      { secret_ref = "git.ssh_passphrase", present = has_passphrase },
    }
    if has_ssh then
      return {
        provider_id = "git",
        state = "ready",
        active_mode = "ssh_key",
        identity_label = has_pass and "SSH key + HTTPS credentials stored"
          or "SSH private key stored",
        capabilities = { "check_updates", "download", "private_repos", "ssh_transport" },
        secret_refs = refs,
      }
    end
    if has_pass then
      return {
        provider_id = "git",
        state = "ready",
        active_mode = "https_credentials",
        identity_label = "HTTPS credentials stored",
        capabilities = { "check_updates", "download", "private_repos" },
        secret_refs = refs,
      }
    end
    return {
      provider_id = "git",
      state = "ready",
      active_mode = "anonymous",
      identity_label = "public remote",
      capabilities = { "check_updates", "download" },
      secret_refs = refs,
    }
  end,

  start = function(mode)
    local selected = mode or "anonymous"
    if selected == "anonymous" then
      return {
        kind = "done",
        step_id = "git.anonymous.done",
        title = "Git tag source ready",
        body = "Tracks remote Git tags and packages the selected tag into a .zip source archive.",
        active_mode = "anonymous",
        identity_label = "public remote",
        capabilities = { "check_updates", "download" },
        actions = {
          { id = "done", label = "Done", style = "primary" },
        },
      }
    end
    if selected == "https_credentials" then
      return {
        step = https_credentials_form(),
        session_state = { stage = "https_form" },
      }
    end
    if selected == "ssh_key" then
      return {
        step = ssh_key_form(),
        session_state = { stage = "ssh_form" },
      }
    end
    return {
      kind = "error",
      step_id = "git.mode.error",
      title = "Unsupported Git mode",
      error = {
        code = "unsupported_mode",
        message = "Unknown setup mode: " .. tostring(selected),
        recoverable = true,
        fallback_mode = "anonymous",
      },
      actions = {
        { id = "retry", label = "Use public remote", style = "primary" },
      },
    }
  end,

  submit = function(state, input, ctx)
    local stage = type(state) == "table" and state.stage or ""
    if stage == "ssh_form" then
      local key_val = input.ssh_private_key
      local stored = type(key_val) == "table" and key_val.present == true
      if not stored and ctx ~= nil then
        stored = ctx.has_secret("git.ssh_key")
      end
      if not stored then
        return {
          step = {
            kind = "error",
            step_id = "git.ssh.missing",
            title = "SSH private key required",
            error = {
              code = "missing_secret",
              message = "Import or paste an SSH private key to finish SSH setup.",
              recoverable = true,
              fallback_mode = "anonymous",
            },
            actions = {
              { id = "retry", label = "Try again", style = "primary" },
            },
          },
          session_state = { stage = "ssh_form" },
        }
      end
      return {
        step = {
          kind = "done",
          step_id = "git.ssh.done",
          title = "Git SSH private key saved",
          body = "SSH Git remotes will authenticate using your imported private key.",
          active_mode = "ssh_key",
          identity_label = "SSH private key stored",
          capabilities = { "check_updates", "download", "private_repos", "ssh_transport" },
          actions = {
            { id = "done", label = "Done", style = "primary" },
          },
        },
        session_state = { stage = "done" },
      }
    end

    if stage == "https_form" then
      local pass_val = input.password
      local stored = type(pass_val) == "table" and pass_val.present == true
      if not stored and ctx ~= nil then
        stored = ctx.has_secret("git.password")
      end
      if not stored then
        return {
          step = {
            kind = "error",
            step_id = "git.https.missing",
            title = "Password or token required",
            error = {
              code = "missing_secret",
              message = "Enter a password or personal access token to finish HTTPS setup.",
              recoverable = true,
              fallback_mode = "anonymous",
            },
            actions = {
              { id = "retry", label = "Try again", style = "primary" },
            },
          },
          session_state = { stage = "https_form" },
        }
      end
      return {
        step = {
          kind = "done",
          step_id = "git.https.done",
          title = "Git HTTPS credentials saved",
          body = "HTTPS Git remotes will authenticate using your stored credentials.",
          active_mode = "https_credentials",
          identity_label = "HTTPS credentials stored",
          capabilities = { "check_updates", "download", "private_repos" },
          actions = {
            { id = "done", label = "Done", style = "primary" },
          },
        },
        session_state = { stage = "done" },
      }
    end

    return {
      step = {
        kind = "done",
        step_id = "git.anonymous.done",
        title = "Git tag source ready",
        body = "Public Git remotes require no additional credentials.",
        active_mode = "anonymous",
        identity_label = "public remote",
        capabilities = { "check_updates", "download" },
        actions = {
          { id = "done", label = "Done", style = "primary" },
        },
      },
      session_state = { stage = "done" },
    }
  end,

  on_error = function(err)
    if type(err) ~= "table" then
      return nil
    end
    local is_auth = err.status == 401 or err.status == 403 or err.kind == "auth_required"
    if not is_auth then
      return nil
    end
    return {
      schema_version = 1,
      code = "git.auth_required",
      severity = "warning",
      title = {
        ["zh-Hans"] = "Git 仓库需要认证",
        ["en-US"] = "Git repository requires authentication",
      },
      message = {
        ["zh-Hans"] = "该 Git 远端需要身份认证。可配置 HTTPS 账号密码/令牌，或导入 SSH 私钥后重试。",
        ["en-US"] = "This Git remote requires authentication. Configure HTTPS credentials or import an SSH private key and retry.",
      },
      actions = {
        {
          type = "configure_secret",
          primary = true,
          label = {
            ["zh-Hans"] = "配置 Git HTTPS 密码/令牌",
            ["en-US"] = "Enter Git HTTPS Password / Token",
          },
          secret = {
            key = "git.password",
            title = {
              ["zh-Hans"] = "Git HTTPS 密码或令牌",
              ["en-US"] = "Git HTTPS Password or Token",
            },
            placeholder = "password or token...",
            help = {
              ["zh-Hans"] = "如需指定用户名，可在 Git 源设置中同时填写用户名。",
              ["en-US"] = "You can also set a username in Git provider settings if required.",
            },
            retry_after_save = true,
          },
        },
        {
          type = "configure_secret",
          primary = false,
          label = {
            ["zh-Hans"] = "导入 Git SSH 私钥",
            ["en-US"] = "Import Git SSH Private Key",
          },
          secret = {
            key = "git.ssh_key",
            title = {
              ["zh-Hans"] = "Git SSH 私钥",
              ["en-US"] = "Git SSH Private Key",
            },
            placeholder = "-----BEGIN OPENSSH PRIVATE KEY-----",
            help = {
              ["zh-Hans"] = "用于 ssh:// 或 git@host:owner/repo.git 地址的私钥认证。",
              ["en-US"] = "Used to authenticate ssh:// or git@host:owner/repo.git remotes.",
            },
            retry_after_save = true,
          },
        },
      },
    }
  end,
}
