# --- Tidepool's inputs (PRD §7.3.2) ---------------------------------------
#
# Tidepool sets these from the request, in a variables file. The volume's
# kind, size and mount path, the region, the template and the instance it
# is attached to are declared as the contract has them; Docker volumes
# have no size, this module has one host, and it supports no attach.

variable "tidepool_volume" {
  description = "The volume spec: its kind, size in bytes and mount path."
  type = object({
    kind       = optional(string, "")
    size_bytes = optional(number, 0)
    mount_path = optional(string, "")
  })
}

variable "tidepool_region" {
  description = "Where the volume is made; this module has one host and doesn't use it."
  type        = string
  default     = ""
}

variable "tidepool_labels" {
  description = "Labels put on the volume."
  type        = map(string)
  default     = {}
}

variable "tidepool_template" {
  description = "The template's infra fields."
  type        = any
  default     = {}
}

variable "tidepool_provider_options" {
  description = "The template's provider_options; the volume uses none."
  type        = map(string)
  default     = {}
}

variable "tidepool_snapshot_id" {
  description = "The snapshot volume-from-snapshot restores, or empty."
  type        = string
  default     = ""
}

variable "tidepool_instance_id" {
  description = "The instance the volume is attached to; always empty, since this module doesn't attach."
  type        = string
  default     = ""
}

# --- The operator's settings ----------------------------------------------

variable "helper_image" {
  description = "The image snapshots are restored in: tar and nothing else needed. Pinned by digest."
  type        = string
  default     = "busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9._:/@+=-]{0,255}$", var.helper_image)) && !strcontains(var.helper_image, "..")
    error_message = "helper_image must be 1-256 letters, digits and . _ : / @ + = -, starting with a letter or digit, without '..'."
  }
}
