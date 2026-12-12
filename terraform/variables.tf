variable "region" { default = "eu-west-3" }
variable "admin_cidr" { description = "Your public IP in /32" }
variable "alert_email" { description = "Budget alert e-mail" }
variable "public_key_path" { default = "~/.ssh/id_ed25519.pub" }
variable "manager_type" { default = "t3.large" }
variable "target_type" { default = "t3.small" }
variable "budget_usd" { default = "20" }
