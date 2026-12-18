# The test module's regions and sizes. It makes nothing.

variable "tidepool_region" {
  type = string
}

output "regions" {
  value = ["local", "remote"]
}

output "sizes" {
  value = var.tidepool_region == "remote" ? ["large"] : ["small", "large"]
}
