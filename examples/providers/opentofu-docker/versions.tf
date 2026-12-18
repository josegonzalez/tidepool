terraform {
  # Tidepool adds the http backend itself (tidepool_backend.tf), so the
  # module configures none.
  required_version = ">= 1.9.0"

  required_providers {
    docker = {
      source  = "kreuzwerker/docker"
      version = "4.7.0"
    }
  }
}

# The Docker host is the operator's, from OpenTofu's environment: the
# provider's env sets DOCKER_HOST (the control server's socket when
# unset), and DOCKER_CERT_PATH for a tcp:// host with client TLS. Nothing
# a template sets reaches this block.
provider "docker" {}
