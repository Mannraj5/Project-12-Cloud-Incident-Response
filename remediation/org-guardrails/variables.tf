variable "aws_profile" {
  description = "Admin profile in the management account."
  type        = string
}

variable "management_account_id" {
  description = "Management account ID (terraform.tfvars only)."
  type        = string
}

variable "allowed_regions" {
  description = "Regions member accounts may use."
  type        = list(string)
  default     = ["ap-southeast-2"]
}

variable "break_glass_role_name" {
  description = "Role exempt from the guardrail, for emergencies. Only the management account can assume it."
  type        = string
  default     = "OrganizationAccountAccessRole"
}
