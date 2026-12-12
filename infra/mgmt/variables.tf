variable "aws_profile" {
  description = "AWS CLI profile with a temporary admin session in the management account."
  type        = string
}

variable "management_account_id" {
  description = "Management account ID (only in terraform.tfvars, never committed)."
  type        = string
}

variable "dev_account_id" {
  description = "harbourline-dev account ID."
  type        = string
}

variable "operator_user_name" {
  description = "Identity Center user name who runs the lab (alex.admin's UserName)."
  type        = string
}

variable "trail_bucket" {
  description = "Name of the organisation CloudTrail bucket."
  type        = string
}

variable "red_team_active" {
  description = "Assign p12-RedTeamOperator on Dev. true only during an attack window."
  type        = bool
  default     = false
}

variable "responder_active" {
  description = "Assign p12-IR-Responder on Dev."
  type        = bool
  default     = true
}

variable "investigator_active" {
  description = "Assign p12-IR-Investigator on the management account."
  type        = bool
  default     = true
}

variable "evidence_retention_days" {
  description = "Object Lock default retention for evidence."
  type        = number
  default     = 30
}
