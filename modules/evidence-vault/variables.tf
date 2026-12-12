variable "name_prefix" {
  description = "Bucket name prefix; the account ID is appended so the name is unique."
  type        = string
  default     = "p12-ir-evidence"
}

variable "lock_mode" {
  description = "Object Lock mode. GOVERNANCE for a lab (can be removed with bypass permission), COMPLIANCE for real evidence."
  type        = string
  default     = "GOVERNANCE"
  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.lock_mode)
    error_message = "lock_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "retention_days" {
  description = "Default retention for every object."
  type        = number
  default     = 30
  validation {
    condition     = var.retention_days >= 1 && var.retention_days <= 3650
    error_message = "retention_days must be 1 to 3650."
  }
}

variable "custodian_principal_arns" {
  description = "Principals (ARN patterns) that may change locks or bypass governance retention, for teardown only."
  type        = list(string)
  validation {
    condition     = length(var.custodian_principal_arns) > 0
    error_message = "Name at least one custodian, or nobody can ever tear the bucket down."
  }
}

variable "kms_key_arn" {
  description = "Optional customer managed KMS key. null = SSE-S3."
  type        = string
  default     = null
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = {}
}
