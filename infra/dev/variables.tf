variable "aws_profile" {
  description = "AWS CLI profile for p12-IR-Responder on Dev."
  type        = string
}

variable "dev_account_id" {
  description = "harbourline-dev account ID (only in terraform.tfvars)."
  type        = string
}

variable "containment_enabled" {
  description = "Kill switch for the containment schedule."
  type        = bool
  default     = true
}

variable "containment_mode" {
  description = "dry-run or enforce."
  type        = string
  default     = "dry-run"
}

variable "containment_interval_minutes" {
  description = "How often containment runs."
  type        = number
  default     = 5
}

variable "containment_allowed_users" {
  description = "IAM users that may hold new access keys."
  type        = list(string)
  default     = []
}

variable "guardduty_enabled" {
  description = "GuardDuty detector in Dev (30-day trial)."
  type        = bool
  default     = false
}
