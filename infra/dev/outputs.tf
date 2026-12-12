output "containment" {
  value = {
    function = module.key_containment.function_name
    log      = module.key_containment.log_group
    schedule = module.key_containment.schedule_state
    mode     = var.containment_mode
  }
}

output "guardduty_detector_id" {
  value = try(aws_guardduty_detector.this[0].id, null)
}
