# The snapshot folder of Tidepool's OpenTofu Docker example (PRD §7.3.2):
# a snapshot is a Docker volume, tps- and 16 hex digits, holding a tar
# archive of the volume it was taken of, made in a throwaway helper
# container with no network that can't make device nodes or change its
# ids, mounting volumes only.

locals {
  volume_re = "^tpv-[0-9a-f]{16}$"
  volume    = var.tidepool_volume.id
  control   = "[\\x00-\\x1f\\x7f]"
  labels    = var.tidepool_labels
  bad_labels = [
    for k, v in local.labels : k
    if !can(regex("^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$", k)) || startswith(k, "tidepool.docker.") ||
    length(v) > 256 || can(regex(local.control, v))
  ]
}

# The snapshot's name, picked once.
resource "terraform_data" "name" {
  input = substr(replace(uuid(), "-", ""), 0, 16)

  lifecycle {
    ignore_changes = [input]

    precondition {
      condition     = can(regex(local.volume_re, local.volume))
      error_message = "The volume ${jsonencode(local.volume)} isn't one this module made (tpv- and 16 hex digits)."
    }
    precondition {
      condition     = length(local.bad_labels) == 0
      error_message = "The labels ${jsonencode(local.bad_labels)} must be letters, digits and . _ / -, not tidepool.docker.*, with values of at most 256 characters without control characters."
    }
  }
}

# Checks the volume exists, and is a volume this module made (its
# tidepool.docker.kind label is volume), since Docker would archive an
# empty one in its place. The format fails the inspect for any other
# volume. It runs the Docker CLI with no shell, once.
resource "terraform_data" "volume_exists" {
  provisioner "local-exec" {
    interpreter = ["docker", "volume", "inspect", "--format", "{{if eq (index .Labels \"tidepool.docker.kind\") \"volume\"}}{{.Name}}{{else}}{{index .Name 9999}}{{end}}"]
    command     = local.volume
  }

  depends_on = [terraform_data.name]
}

resource "docker_volume" "this" {
  name = "tps-${terraform_data.name.output}"

  dynamic "labels" {
    for_each = local.labels
    content {
      label = labels.key
      value = labels.value
    }
  }
  labels {
    label = "tidepool.docker.kind"
    value = "snapshot"
  }

  depends_on = [terraform_data.volume_exists]
}

# Archives the volume into the snapshot, once, in the same kind of
# helper container as a restore.
resource "terraform_data" "archive" {
  triggers_replace = [docker_volume.this.name]

  provisioner "local-exec" {
    interpreter = [
      "docker", "run", "--rm", "--network", "none", "--label", "tidepool.docker.kind=helper",
      "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER", "--cap-add", "FSETID",
      "--security-opt", "no-new-privileges", "--pids-limit", "64", "--memory", "256m",
      "--mount", "type=volume,src=${local.volume},dst=/from,readonly",
      "--mount", "type=volume,src=${docker_volume.this.name},dst=/to",
      var.helper_image, "tar", "-C", "/from", "-cf", "/to/snapshot.tar",
    ]
    command = "."
  }
}
