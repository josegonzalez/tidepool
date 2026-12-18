# The test module's volumes: a terraform_data per volume, with an id
# picked once, that keeps its size, attachment and snapshot.

variable "tidepool_volume" {
  type = object({
    kind       = string
    size_bytes = number
    mount_path = string
  })
}

variable "tidepool_region" {
  type = string
}

variable "tidepool_labels" {
  type = map(string)
}

variable "tidepool_template" {
  type = any
}

variable "tidepool_provider_options" {
  type = map(string)
}

variable "tidepool_snapshot_id" {
  type = string
}

variable "tidepool_instance_id" {
  type = string
}

resource "terraform_data" "id" {
  input = "vol-${substr(replace(uuid(), "-", ""), 0, 8)}"

  lifecycle {
    ignore_changes = [input]
  }
}

resource "terraform_data" "volume" {
  input = {
    size     = var.tidepool_volume.size_bytes
    region   = var.tidepool_region
    snapshot = var.tidepool_snapshot_id
    attached = var.tidepool_instance_id
  }
}

output "volume_id" {
  value = terraform_data.id.output
}

output "attached_to" {
  value = terraform_data.volume.output.attached
}

output "size_bytes" {
  value = terraform_data.volume.output.size
}
