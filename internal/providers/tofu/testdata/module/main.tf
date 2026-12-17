# A module for the tests: it needs no plugins or network, only
# OpenTofu's built-in terraform_data. The instance exists while the
# power is on or off; addresses and a cost estimate come from its
# inputs.

variable "tidepool_vm" {
  type = object({
    id     = string
    name   = string
    owner  = string
    region = string
    labels = map(string)
  })
}

variable "tidepool_template" {
  type = any
}

variable "tidepool_provider_options" {
  type = map(string)
}

variable "tidepool_user_data" {
  type      = string
  sensitive = true
}

variable "tidepool_volumes" {
  type = any
}

variable "tidepool_power" {
  type = string
}

resource "terraform_data" "instance" {
  input = {
    vm        = var.tidepool_vm
    user_data = var.tidepool_user_data
  }
}

resource "terraform_data" "power" {
  input = var.tidepool_power
}

output "instance_id" {
  value = "i-${var.tidepool_vm.id}"
}

output "addresses" {
  value = {
    public  = ["192.0.2.10"]
    private = ["10.0.0.10"]
  }
}

output "cost_estimate" {
  value = {
    hourly_cents = 1.5
  }
}

output "user_data" {
  value     = terraform_data.instance.output.user_data
  sensitive = true
}
