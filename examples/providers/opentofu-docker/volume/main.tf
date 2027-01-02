# The volume folder of Tidepool's OpenTofu Docker example (PRD §7.3.2):
# each volume is a named Docker volume, tpv- and 16 hex digits, which a
# server mounts at create when its volume spec has the volume's id. A
# volume made from a snapshot gets the snapshot's tar archive unpacked
# into it. Docker can't add a mount to a container or give a volume a
# size, so tidepool.json doesn't list volume-attach, volume-detach or
# volume-resize.

locals {
  snapshot_re = "^tps-[0-9a-f]{16}$"
  snapshot    = var.tidepool_snapshot_id
  control     = "[\\x00-\\x1f\\x7f]"
  labels      = var.tidepool_labels
  bad_labels = [
    for k, v in local.labels : k
    if !can(regex("^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$", k)) || startswith(k, "tidepool.docker.") ||
    length(v) > 256 || can(regex(local.control, v))
  ]
}

# Checks the snapshot exists, and is a snapshot this module made (its
# tidepool.docker.kind label is snapshot), before anything is made from
# it, since Docker would mount an empty volume in its place. The format
# fails the inspect for any other volume. It runs the Docker CLI with no
# shell, once.
resource "terraform_data" "snapshot_exists" {
  count = local.snapshot != "" ? 1 : 0

  provisioner "local-exec" {
    interpreter = ["docker", "volume", "inspect", "--format", "{{if eq (index .Labels \"tidepool.docker.kind\") \"snapshot\"}}{{.Name}}{{else}}{{index .Name 9999}}{{end}}"]
    command     = local.snapshot
  }
}

# The name is picked once. An empty volume's is the only resource, so when
# Docker refuses it the state stays empty, which tells Tidepool that nothing
# was made.
resource "docker_volume" "this" {
  name = "tpv-${substr(replace(uuid(), "-", ""), 0, 16)}"

  dynamic "labels" {
    for_each = local.labels
    content {
      label = labels.key
      value = labels.value
    }
  }
  labels {
    label = "tidepool.docker.kind"
    value = "volume"
  }

  lifecycle {
    ignore_changes = [name]

    precondition {
      condition     = local.snapshot == "" || can(regex(local.snapshot_re, local.snapshot))
      error_message = "The snapshot ${jsonencode(local.snapshot)} isn't one this module made (tps- and 16 hex digits)."
    }
    precondition {
      condition     = length(local.bad_labels) == 0
      error_message = "The labels ${jsonencode(local.bad_labels)} must be letters, digits and . _ / -, not tidepool.docker.*, with values of at most 256 characters without control characters."
    }
  }

  depends_on = [terraform_data.snapshot_exists]
}

# Unpacks the snapshot's archive into the new volume, once, in a
# throwaway helper container with no network, only the capabilities tar
# needs to restore owners and modes, no new privileges and capped
# processes and memory, mounting volumes only.
resource "terraform_data" "restore" {
  count            = local.snapshot != "" ? 1 : 0
  triggers_replace = [docker_volume.this.name]

  provisioner "local-exec" {
    interpreter = [
      "docker", "run", "--rm", "--network", "none", "--label", "tidepool.docker.kind=helper",
      "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER", "--cap-add", "FSETID",
      "--security-opt", "no-new-privileges", "--pids-limit", "64", "--memory", "256m",
      "--mount", "type=volume,src=${local.snapshot},dst=/from,readonly",
      "--mount", "type=volume,src=${docker_volume.this.name},dst=/to",
      var.helper_image, "tar", "-C", "/to", "-xf",
    ]
    command = "/from/snapshot.tar"
  }

  depends_on = [terraform_data.snapshot_exists]
}
