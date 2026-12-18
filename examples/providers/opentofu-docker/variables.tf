# --- Tidepool's inputs (PRD §7.3.2) ---------------------------------------
#
# Tidepool sets these from the request, in a variables file. A template's
# values reach the module only through tidepool_template and
# tidepool_provider_options, and the module checks both against the
# operator's settings below.

variable "tidepool_vm" {
  description = "The server: its id, name, owner, region and labels."
  type = object({
    id     = string
    name   = string
    owner  = string
    region = string
    labels = map(string)
  })
}

variable "tidepool_template" {
  description = "The template's infra fields: id, version, image, size, arch and provider_options."
  type        = any
}

variable "tidepool_provider_options" {
  description = "The template's provider_options: runtime and network."
  type        = map(string)
  default     = {}
}

variable "tidepool_user_data" {
  description = "The server's user-data, copied into the container as /etc/tidepool/user-data. It holds the join token."
  type        = string
  sensitive   = true
  default     = ""
}

variable "tidepool_volumes" {
  description = "The server's home and data volume specs."
  type = list(object({
    id         = optional(string, "")
    kind       = optional(string, "")
    size_bytes = optional(number, 0)
    mount_path = optional(string, "")
  }))
  default = []
}

variable "tidepool_power" {
  description = "on runs the container, off stops it and keeps it."
  type        = string
  default     = "on"

  validation {
    condition     = contains(["on", "off"], var.tidepool_power)
    error_message = "tidepool_power must be on or off."
  }
}

# --- The operator's settings ----------------------------------------------
#
# Set these with TF_VAR_<name> in the provider's env. They decide what a
# template may choose, so keep them to declared providers (see README.md).

variable "sizes" {
  description = "The sizes templates may choose, each a CPU and memory (MiB) limit and an optional hourly cost in cents. The first is the default."
  type = list(object({
    name         = string
    cpus         = number
    memory       = number
    hourly_cents = optional(number)
  }))
  default = [
    { name = "1cpu-1g", cpus = 1, memory = 1024 },
    { name = "2cpu-4g", cpus = 2, memory = 4096 },
    { name = "4cpu-8g", cpus = 4, memory = 8192 },
  ]

  validation {
    condition = length(var.sizes) > 0 && alltrue([
      for s in var.sizes : can(regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", s.name)) && s.cpus > 0 && s.memory >= 6
    ])
    error_message = "sizes must name at least one size, each with 1-64 letters, digits, '.', '_' and '-', more than 0 cpus and at least 6 MiB of memory."
  }
  validation {
    condition     = length(distinct([for s in var.sizes : s.name])) == length(var.sizes)
    error_message = "sizes must not name a size twice."
  }
}

variable "runtimes" {
  description = "The runtimes templates may choose: runc, runsc (gVisor), sysbox-runc or privileged. The first is the default."
  type        = list(string)
  default     = ["runc", "runsc"]

  validation {
    condition     = length(var.runtimes) > 0 && alltrue([for r in var.runtimes : contains(["runc", "runsc", "sysbox-runc", "privileged"], r)])
    error_message = "runtimes must list at least one of runc, runsc, sysbox-runc and privileged, and nothing else."
  }
}

variable "networks" {
  description = "The Docker networks templates may join. None by default, so containers use Docker's bridge and the agent's tunnel."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for n in var.networks : can(regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", n))])
    error_message = "networks must be names of 1-64 letters, digits, '.', '_' and '-', starting with a letter or digit."
  }
}

variable "stop_timeout" {
  description = "Seconds a container has to stop before it is killed, on stop and on destroy."
  type        = number
  default     = 10

  validation {
    condition     = floor(var.stop_timeout) == var.stop_timeout && var.stop_timeout >= 0 && var.stop_timeout <= 600
    error_message = "stop_timeout must be a whole number of seconds, 0-600."
  }
}
