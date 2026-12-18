# The outputs Tidepool reads (PRD §7.3.2). They are null once the
# container is gone, which status reports as gone.

output "instance_id" {
  description = "The container's name."
  value       = try(docker_container.this.name, null)
}

output "addresses" {
  description = "The container's addresses on its Docker networks, all private; no ports are published."
  value = {
    public  = []
    private = try([for n in values(jsondecode(data.local_command.networks.stdout)) : n.IPAddress if n.IPAddress != ""], [])
  }
}

output "cost_estimate" {
  description = "The size's hourly cost, when the operator sets one."
  value       = try(local.size.hourly_cents, null) != null ? { hourly_cents = local.size.hourly_cents } : null
}

output "user_data_delivered" {
  description = "Whether a start copied its user-data, with a fresh join token, into the container before starting it (PRD §7.4.5)."
  value       = var.tidepool_power == "on" && nonsensitive(var.tidepool_user_data != "")
}
