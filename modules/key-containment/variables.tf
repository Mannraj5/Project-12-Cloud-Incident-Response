variable "name" {
  description = "Name for the function, schedule, roles and log group."
  type        = string
  default     = "p12-key-containment"
}

variable "enabled" {
  description = "Kill switch. false = the schedule is DISABLED and nothing runs."
  type        = bool
  default     = true
}

variable "mode" {
  description = "dry-run logs what it would do; enforce deactivates keys."
  type        = string
  default     = "dry-run"
  validation {
    condition     = contains(["dry-run", "enforce"], var.mode)
    error_message = "mode must be dry-run or enforce."
  }
}

variable "interval_minutes" {
  description = "How often the check runs."
  type        = number
  default     = 5
  validation {
    condition     = var.interval_minutes >= 1 && var.interval_minutes <= 60
    error_message = "interval_minutes must be 1 to 60."
  }
}

variable "lookback_minutes" {
  description = "Keys created within this window are checked. Keep it longer than the interval so a slow run never misses a key."
  type        = number
  default     = 15
}

variable "allowed_users" {
  description = "IAM user names allowed to have new access keys."
  type        = list(string)
  default     = []
}

variable "exempt_tag" {
  description = "Users with this tag set to true are skipped."
  type        = string
  default     = "p12-containment-exempt"
}

variable "reserved_concurrency" {
  description = "Reserved concurrency for the function. null = unreserved (needed in accounts with the default quota of 10)."
  type        = number
  default     = null
}

variable "log_retention_days" {
  description = "CloudWatch log retention for the function."
  type        = number
  default     = 30
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = {}
}
