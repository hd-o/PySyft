terraform {
  required_version = ">= 1.5, < 2"
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.75.0" }
  }
}

variable "repository_name" {
  type        = string
  description = "Name for the private, immutable reference image repository."
}

variable "disposable" {
  type    = bool
  default = false
}

resource "aws_ecr_repository" "guest" {
  name                 = var.repository_name
  image_tag_mutability = "IMMUTABLE"
  force_delete         = var.disposable
}

output "repository_url" {
  value = aws_ecr_repository.guest.repository_url
}
