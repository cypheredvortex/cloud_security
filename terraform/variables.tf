variable "region" { default = "eu-west-3" }
variable "admin_cidr" {
  description = "Your public IPv4 address in /32"
  type        = string
  validation {
    condition     = can(cidrnetmask(var.admin_cidr)) && endswith(var.admin_cidr, "/32")
    error_message = "Set admin_cidr to one IPv4 address in /32 notation."
  }
}
variable "alert_email" { description = "Budget alert e-mail" }
variable "public_key_path" { default = "~/.ssh/id_ed25519.pub" }
variable "manager_type" { default = "c6i.xlarge" }
variable "target_type" { default = "t3.small" }
variable "budget_usd" { default = "20" }
variable "enable_vulnerable" { default = false }
variable "enable_thehive" { default = false }
variable "enable_containment" { default = false }
