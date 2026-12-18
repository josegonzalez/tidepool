# The output Tidepool reads (PRD §7.3.2).

output "volume_id" {
  description = "The volume's name."
  value       = docker_volume.this.name
}
