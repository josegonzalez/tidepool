# The catalog folder of Tidepool's OpenTofu Docker example (PRD §7.3.2):
# the regions and sizes the template editor may offer. It makes nothing
# and keeps no state.

variable "tidepool_region" {
  description = "The region sizes are asked about; this module has one host and doesn't use it."
  type        = string
  default     = ""
}

# The operator's sizes, as the servers get them (../variables.tf); only
# their names are read here.
variable "sizes" {
  description = "The sizes templates may choose. The first is the default."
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

output "regions" {
  description = "The module's one host, as the Docker script calls a single host."
  value       = ["local"]
}

output "sizes" {
  description = "The sizes' names, the default first."
  value       = [for s in var.sizes : s.name]
}
