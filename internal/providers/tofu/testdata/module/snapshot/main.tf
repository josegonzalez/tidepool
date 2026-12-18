# The test module's snapshots: a terraform_data per snapshot, named after
# the volume it was taken of.

variable "tidepool_volume" {
  type = object({
    id         = string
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

resource "terraform_data" "snapshot" {
  input = "snap-of-${var.tidepool_volume.id}"
}

output "snapshot_id" {
  value = terraform_data.snapshot.output
}
