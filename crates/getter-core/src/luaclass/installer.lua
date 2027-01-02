local installer = {}

function installer.artifact(name)
  return { artifact = name }
end

function installer.magisk_module(spec)
  spec.kind = "magisk_module"
  return spec
end

function installer.command(spec)
  return spec
end

function installer.android_apk(spec)
  spec.kind = "android_apk"
  return spec
end

function installer.portable_archive(spec)
  spec = spec or {}
  spec.kind = "portable_archive"
  return spec
end

return installer
