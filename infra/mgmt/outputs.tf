output "evidence_bucket" {
  value = module.evidence_vault.bucket
}

output "athena_workgroup" {
  value = aws_athena_workgroup.ir.name
}

output "assignments" {
  value = {
    red_team     = var.red_team_active
    responder    = var.responder_active
    investigator = var.investigator_active
  }
}
