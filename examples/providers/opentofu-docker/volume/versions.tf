terraform {
  # Tidepool adds the http backend itself (tidepool_backend.tf), so the
  # folder configures none.
  required_version = ">= 1.9.0"

  required_providers {
    docker = {
      source  = "kreuzwerker/docker"
      version = "4.7.0"
    }
  }
}

# The operator's Docker host, from OpenTofu's environment, as for the
# servers (../versions.tf).
provider "docker" {}
