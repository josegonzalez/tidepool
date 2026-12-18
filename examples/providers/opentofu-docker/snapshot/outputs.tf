# The output Tidepool reads (PRD §7.3.2).

output "snapshot_id" {
  description = "The snapshot volume's name."
  value       = docker_volume.this.name
}
