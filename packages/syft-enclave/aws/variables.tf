variable "region" {
  type    = string
  default = "us-east-1"
  validation {
    condition     = var.region == "us-east-1"
    error_message = "The reference trial targets us-east-1."
  }
}
variable "name" {
  type = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,24}$", var.name))
    error_message = "Use a unique 3-25 character lowercase deployment name."
  }
}
variable "bucket_name" { type = string }
variable "vpc_id" { type = string }
variable "public_subnets" {
  type        = list(string)
  description = "Two public subnets in different AZs in the VPC. The NAT uses the first."
  validation {
    condition     = length(distinct(var.public_subnets)) == 2 && length(var.public_subnets) == 2
    error_message = "Provide two different public subnets."
  }
}
variable "private_cidr" {
  type        = string
  description = "Free IPv4 subnet inside the VPC; the deployment owns its routes and NAT."
}
variable "verifier_cidrs" {
  type        = list(string)
  description = "IPv4 ranges of the owners and researcher that may fetch signed attestation."
  validation {
    condition     = length(var.verifier_cidrs) > 0 && alltrue([for cidr in var.verifier_cidrs : can(cidrnetmask(cidr)) && cidr != "0.0.0.0/0"])
    error_message = "Supply specific IPv4 verifier CIDRs."
  }
}
variable "enclave_email" { type = string }
variable "data_owners" {
  type        = set(string)
  description = "Enrolled owner emails whose approval is required for every job."
  validation {
    condition     = length(var.data_owners) > 0
    error_message = "Supply at least one enrolled data owner."
  }
}
variable "participants" {
  type = map(object({
    principal_arn   = string
    key_fingerprint = string
  }))
  validation {
    condition     = alltrue([for member in values(var.participants) : can(regex("^[0-9a-f]{64}$", member.key_fingerprint))])
    error_message = "Each local participant must supply a trusted SHA-256 identity key fingerprint."
  }
}
variable "image" {
  type        = string
  description = "Pinned, single-platform linux/amd64 reference image in private ECR."
  validation {
    condition     = can(regex("^[0-9]{12}\\.dkr\\.ecr\\.us-east-1\\.amazonaws\\.com/[a-z0-9_./-]+@sha256:[0-9a-f]{64}$", var.image))
    error_message = "Specify the full immutable ECR image reference (registry/repository@sha256:digest)."
  }
}
variable "disposable" {
  type        = bool
  description = "Permit deletion of the trial collaboration bucket and its contents during destroy."
  default     = false
}
