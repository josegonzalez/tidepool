# Tidepool's OpenTofu Docker example (PRD §7.3.2, §7.3.3): each server is
# a container on the operator's Docker host, which runs the image's
# agent as PID 1 with the user-data copied in before every start.

locals {
  name_re  = "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
  image_re = "^[A-Za-z0-9][A-Za-z0-9._:/@+=-]{0,255}$"
  path_re  = "^(/[A-Za-z0-9._@+=-]+)+$"

  template = var.tidepool_template
  image    = try(tostring(local.template.image), "")
  arch     = try(tostring(local.template.arch), "")
  options  = var.tidepool_provider_options

  # The size: the template's, or the operator's first.
  size_name = try(tostring(local.template.size), "") != "" ? tostring(local.template.size) : var.sizes[0].name
  sizes     = { for s in var.sizes : s.name => s }
  size      = can(regex(local.name_re, local.size_name)) ? lookup(local.sizes, local.size_name, null) : null

  # The runtime and network: the template's choice among the operator's.
  runtime = lookup(local.options, "runtime", var.runtimes[0])
  network = lookup(local.options, "network", "")

  known_options = ["runtime", "network"]
  bad_options   = [for k in keys(local.options) : k if !contains(local.known_options, k)]
  # Labels and options are refused with a control character, NUL included.
  # The messages below show a template's values only through jsonencode,
  # which escapes them, so none reaches a terminal as it is.
  control    = "[\\x00-\\x1f\\x7f]"
  bad_values = [for k, v in local.options : k if can(regex(local.control, v))]
  labels     = var.tidepool_vm.labels
  bad_labels = [
    for k, v in local.labels : k
    if !can(regex("^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$", k)) || startswith(k, "tidepool.docker.") ||
    length(v) > 256 || can(regex(local.control, v))
  ]
  # A volume with an id is a named volume the volume folder made
  # (tpv- and 16 hex digits, so it can't name a host path); one without
  # is scratch space removed with the container.
  volume_re = "^tpv-[0-9a-f]{16}$"
  bad_volumes = [
    for i, v in var.tidepool_volumes : i
    if(v.id != "" && !can(regex(local.volume_re, v.id))) || !can(regex(local.path_re, v.mount_path)) || can(regex("(^|/)\\.\\.?(/|$)", v.mount_path))
  ]
  named_volumes = toset([for v in var.tidepool_volumes : v.id if v.id != ""])
}

# Checks each named volume exists, and is a volume this module made (its
# tidepool.docker.kind label is volume), before the container is made,
# since Docker would make an empty one in its place. The format fails the
# inspect for any other volume. It runs the Docker CLI with no shell,
# once. That the volume is the caller's is the Service's to check.
resource "terraform_data" "volume_exists" {
  for_each = length(local.bad_volumes) == 0 ? local.named_volumes : toset([])

  provisioner "local-exec" {
    interpreter = ["docker", "volume", "inspect", "--format", "{{if eq (index .Labels \"tidepool.docker.kind\") \"volume\"}}{{.Name}}{{else}}{{index .Name 9999}}{{end}}"]
    command     = each.key
  }
}

# The container's name, tpi- and 16 hex digits, picked once.
resource "terraform_data" "name" {
  input = substr(replace(uuid(), "-", ""), 0, 16)

  lifecycle {
    ignore_changes = [input]
  }
}

resource "docker_image" "this" {
  name         = local.image
  platform     = local.arch != "" ? "linux/${local.arch}" : null
  keep_locally = true

  lifecycle {
    precondition {
      condition     = can(regex(local.image_re, local.image)) && !strcontains(local.image, "..")
      error_message = "The template's image must be 1-256 letters, digits and . _ : / @ + = -, starting with a letter or digit, without '..'."
    }
    precondition {
      condition     = contains(["", "amd64", "arm64"], local.arch)
      error_message = "The template's arch must be amd64 or arm64."
    }
    precondition {
      condition     = length(local.bad_options) == 0
      error_message = "The provider_options ${jsonencode(local.bad_options)} aren't options of this provider; it has runtime and network."
    }
    precondition {
      condition     = length(local.bad_values) == 0
      error_message = "The provider_options ${jsonencode(local.bad_values)} must have no control characters."
    }
    precondition {
      condition     = local.size != null
      error_message = "The template's size ${jsonencode(local.size_name)} isn't one of the provider's: ${join(", ", keys(local.sizes))}."
    }
    precondition {
      condition     = contains(var.runtimes, local.runtime)
      error_message = "provider_options.runtime ${jsonencode(local.runtime)} isn't allowed; the provider allows: ${join(", ", var.runtimes)}."
    }
    precondition {
      condition     = local.network == "" || contains(var.networks, local.network)
      error_message = "provider_options.network ${jsonencode(local.network)} isn't allowed; the provider allows: ${length(var.networks) > 0 ? join(", ", var.networks) : "none"}."
    }
    precondition {
      condition     = length(local.bad_labels) == 0
      error_message = "The labels ${jsonencode(local.bad_labels)} must be letters, digits and . _ / -, not tidepool.docker.*, with values of at most 256 characters without control characters."
    }
    precondition {
      condition     = length(local.bad_volumes) == 0
      error_message = "Each volume needs a clean absolute mount_path, and an id only of a volume this module's volume folder made (tpv- and 16 hex digits)."
    }
  }
}

resource "docker_container" "this" {
  name     = "tpi-${terraform_data.name.output}"
  hostname = "tpi-${terraform_data.name.output}"
  # The image pulled for the template's arch. The container's platform
  # isn't set: Docker reports it as only "linux", which would replace the
  # container at every apply.
  image   = docker_image.this.image_id
  restart = "no"

  lifecycle {
    # A tag that moves on the host gives the image a new id, which would
    # replace the container, its writable layer and its volumes at the
    # next stop or start. A server keeps the image it was made from.
    # Containers made before the user-data was copied in at every start
    # had it uploaded and started at once; they are kept as they are, and
    # so are those made without the sysctls.
    ignore_changes = [image, upload, start, sysctls]
  }

  # The size's limits. Docker reports a whole number of CPUs as "1.0".
  cpus   = floor(local.size.cpus) == local.size.cpus ? format("%.1f", local.size.cpus) : tostring(local.size.cpus)
  memory = local.size.memory
  # Docker's default, memory and as much swap, set so it reads back the
  # same.
  memory_swap = local.size.memory * 2

  # The runtime: privileged is runc with --privileged, the only way this
  # module ever sets it, and only when the operator lists it.
  runtime    = local.runtime == "privileged" ? "runc" : local.runtime
  privileged = local.runtime == "privileged"

  # Power. A stopped container is kept, with its filesystem. The container
  # is made stopped and OpenTofu never starts it itself: the user-data is
  # copied in first (ephemeral.local_command.user_data), and then
  # terraform_data.power starts it, or stops it when the power is off.
  must_run              = false
  start                 = false
  stop_timeout          = var.stop_timeout
  destroy_grace_seconds = var.stop_timeout
  # Anonymous volumes go with the container.
  remove_volumes = true

  dynamic "labels" {
    for_each = local.labels
    content {
      label = labels.key
      value = labels.value
    }
  }
  labels {
    label = "tidepool.docker.kind"
    value = "instance"
  }

  # The template's network, in place of Docker's bridge, as docker run
  # --network does. No ports are published.
  network_mode = local.network != "" ? local.network : "bridge"

  # Docker lets every user bind every port. sshd's must stay its own while
  # it reloads. A container on the host's network has the host's limit.
  sysctls = local.network == "host" ? null : { "net.ipv4.ip_unprivileged_port_start" = "23" }

  # Each volume at its mount path: a named volume, which outlives the
  # container, or scratch space removed with it.
  dynamic "volumes" {
    for_each = var.tidepool_volumes
    content {
      volume_name    = volumes.value.id != "" ? volumes.value.id : null
      container_path = volumes.value.mount_path
    }
  }
  depends_on = [terraform_data.volume_exists]
}

# The user-data, which holds the server's join token, as a tar archive of
# /etc/tidepool/user-data (root, mode 0600) for docker container cp to read
# from its standard input (PRD §7.3.5, §7.4.5). A create's user-data, and
# each start's with a fresh join token, is copied in while the container
# is stopped, before terraform_data.power starts it, so the agent, PID 1,
# reads it as it starts. The module writes no file and keeps nothing in
# the state: the archive is an ephemeral resource's input, which OpenTofu
# doesn't store, and the variable is sensitive, so no log shows it. Only
# the runner's inputs file (mode 0600) in the call's working directory
# holds it, until the call ends.
locals {
  # A tar header is ASCII, NULs and octal numbers; its checksum is the sum
  # of its bytes, with the checksum field counted as spaces.
  ascii = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"
  codes = { for i, c in split("", local.ascii) : c => i + 32 }
  nul   = { for n in [2, 8, 12, 32, 54, 91, 100, 155, 512, 1024] : n => join("", [for i in range(n) : "\u0000"]) }

  user_data = var.tidepool_user_data
  # The user-data's length in bytes, from its base64 form, since length
  # counts characters.
  user_data_b64  = base64encode(local.user_data)
  user_data_size = length(local.user_data_b64) / 4 * 3 - (endswith(local.user_data_b64, "==") ? 2 : endswith(local.user_data_b64, "=") ? 1 : 0)
  user_data_pad  = (512 - local.user_data_size % 512) % 512

  # Each header in two parts around its checksum: the name (100), mode,
  # uid and gid (8 each), size and mtime (12 each); then the type flag,
  # the link name (100), "ustar" and its version, user and group names
  # (32 each), device numbers (8 each), prefix (155) and padding (12).
  tar_tail = "${local.nul[100]}ustar\u000000${local.nul[32]}${local.nul[32]}${local.nul[8]}${local.nul[8]}${local.nul[155]}${local.nul[12]}"
  dir_head = "tidepool/${local.nul[91]}0000755\u00000000000\u00000000000\u0000${format("%011o", 0)}\u0000${format("%011o", 0)}\u0000"
  dir_tail = "5${local.tar_tail}"
  file_head = join("", [
    "tidepool/user-data${substr(local.nul[100], 0, 82)}0000600\u00000000000\u00000000000\u0000",
    "${format("%011o", local.user_data_size)}\u0000${format("%011o", 0)}\u0000",
  ])
  file_tail = "0${local.tar_tail}"
  dir_sum   = sum([for c in split("", "${local.dir_head}        ${local.dir_tail}") : lookup(local.codes, c, 0)])
  file_sum  = sum([for c in split("", "${local.file_head}        ${local.file_tail}") : lookup(local.codes, c, 0)])
  user_data_tar = join("", [
    local.dir_head, format("%06o", local.dir_sum), "\u0000 ", local.dir_tail,
    local.file_head, format("%06o", local.file_sum), "\u0000 ", local.file_tail,
    local.user_data, substr(local.nul[512], 0, local.user_data_pad), local.nul[1024],
  ])
}

# Copies the user-data into the container, with the Docker CLI and
# OpenTofu's environment, never through a shell, whenever the power is
# on and there is user-data: before the container's first start, and
# before each start, while the container is stopped. An apply that only
# checks the container (status) copies the same user-data again; an agent
# that reads it meanwhile tries again.
ephemeral "local_command" "user_data" {
  count     = var.tidepool_power == "on" && nonsensitive(var.tidepool_user_data != "") ? 1 : 0
  command   = "docker"
  arguments = ["container", "cp", "-", "${docker_container.this.name}:/etc/"]
  stdin     = local.user_data_tar
}

# Stops the container when the power goes off, and starts it when it comes
# back on, by its id, with the Docker CLI and OpenTofu's environment (and
# so the operator's DOCKER_HOST), never through a shell. Every apply stops
# it again with the power off, or starts it again with the power on, in
# case it was started or stopped outside Tidepool.
resource "terraform_data" "power" {
  triggers_replace = [docker_container.this.id, var.tidepool_power, plantimestamp()]
  depends_on       = [ephemeral.local_command.user_data]

  provisioner "local-exec" {
    interpreter = var.tidepool_power == "on" ? ["docker", "container", "start"] : ["docker", "container", "stop", "-t", tostring(var.stop_timeout)]
    command     = docker_container.this.id
  }
}

# The container's addresses on its Docker networks, read with the Docker
# CLI once terraform_data.power has started it, since the container's own
# attributes are read before its first start. A container that is gone
# has none.
data "local_command" "networks" {
  command                  = "docker"
  arguments                = ["container", "inspect", "--format", "{{json .NetworkSettings.Networks}}", docker_container.this.id]
  allow_non_zero_exit_code = true
  depends_on               = [terraform_data.power]
}
