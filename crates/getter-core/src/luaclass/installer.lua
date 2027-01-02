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

function installer.node_package(spec)
  spec = spec or {}
  spec.kind = "node_package"
  return spec
end

function installer.python_package(spec)
  spec = spec or {}
  spec.kind = "python_package"
  return spec
end

return installer
