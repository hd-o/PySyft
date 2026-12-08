variable "bucket_name" {
  type        = string
  description = "Globally unique name of this collaboration's S3 bucket."
}

variable "participants" {
  type        = map(string)
  description = "Map from lowercase PySyft handle to the IAM principal allowed to assume that participant's role."
  validation {
    condition = alltrue([
      for handle, principal in var.participants :
      can(regex("^[a-z0-9._+-]+@[a-z0-9.-]+$", handle)) &&
      can(regex("^arn:[^:]+:iam::[0-9]{12}:(role|user)/[^*?]+$", principal))
    ])
    error_message = "Each entry requires a lowercase email handle and the exact ARN of an IAM role or user."
  }
}

variable "pairs" {
  type        = set(tuple([string, string]))
  description = "Pairs authorized to open directional mailboxes. Supply each pair once."
}

variable "force_destroy" {
  type        = bool
  default     = false
  description = "Empty the bucket on teardown. Enable only for a disposable collaboration."
}

variable "ecs_task_handle" {
  type        = string
  description = "Optional additional enclave handle whose scoped member role is assumed directly by ECS tasks."
  default     = null
  validation {
    condition     = var.ecs_task_handle == null ? true : can(regex("^[a-z0-9._+-]+@[a-z0-9.-]+$", var.ecs_task_handle))
    error_message = "The ECS task handle must be a lowercase email address."
  }
}
