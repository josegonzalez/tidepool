# --- Tidepool's inputs (PRD §7.3.2) ---------------------------------------

variable "tidepool_volume" {
  description = "The volume to snapshot: its id, kind, size in bytes and mount path."
  type = object({
    id         = string
    kind       = optional(string, "")
    size_bytes = optional(number, 0)
    mount_path = optional(string, "")
  })
}

variable "tidepool_region" {
  description = "Where the volume is; this module has one host and doesn't use it."
  type        = string
  default     = ""
}

variable "tidepool_labels" {
  description = "Labels put on the snapshot."
  type        = map(string)
  default     = {}
}

# --- The operator's settings ----------------------------------------------

variable "helper_image" {
  description = "The image snapshots are archived in: tar and nothing else needed. Pinned by digest."
  type        = string
  default     = "busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9._:/@+=-]{0,255}$", var.helper_image)) && !strcontains(var.helper_image, "..")
    error_message = "helper_image must be 1-256 letters, digits and . _ : / @ + = -, starting with a letter or digit, without '..'."
  }
}
