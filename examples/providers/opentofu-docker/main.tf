# Tidepool's OpenTofu Docker example (PRD §7.3.2, §7.3.3): each server is
# a container on the operator's Docker host, which runs the image's
# agent as PID 1 with the user-data copied in.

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
    ignore_changes = [image]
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

  # Power. A stopped container is kept, with its filesystem: off sets
  # must_run false so OpenTofu leaves it stopped, and terraform_data.power
  # stops it; on starts it again.
  must_run              = var.tidepool_power == "on"
  start                 = true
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

  # The user-data, for the agent's bootstrap, written before the
  # container first starts.
  dynamic "upload" {
    for_each = nonsensitive(var.tidepool_user_data != "") ? [1] : []
    content {
      file        = "/etc/tidepool/user-data"
      content     = var.tidepool_user_data
      permissions = "0600"
    }
  }
}

# Stops the container when the power goes off, and starts it when it comes
# back on, by its id, with the Docker CLI and OpenTofu's environment (and
# so the operator's DOCKER_HOST), never through a shell. Every apply with
# the power off stops it again, in case it was started outside Tidepool.
resource "terraform_data" "power" {
  triggers_replace = [docker_container.this.id, var.tidepool_power, var.tidepool_power == "off" ? plantimestamp() : ""]

  provisioner "local-exec" {
    interpreter = var.tidepool_power == "on" ? ["docker", "container", "start"] : ["docker", "container", "stop", "-t", tostring(var.stop_timeout)]
    command     = docker_container.this.id
  }
}
