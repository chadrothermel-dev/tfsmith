variable "project_name" {
  description = "Short project identifier used for resource naming."
  type        = string
}

variable "environment" {
  description = "Deployment environment (e.g. dev, staging, prod)."
  type        = string
}

variable "region" {
  description = "Azure region for all resources."
  type        = string
  default     = "eastus2"
}

variable "vnet_cidr" {
  description = "Virtual network CIDR block."
  type        = string
  default     = "10.20.0.0/16"
}

variable "subnet_cidr" {
  description = "Workload subnet CIDR block."
  type        = string
  default     = "10.20.1.0/24"
}

variable "allowed_cidr_blocks" {
  description = "Trusted management CIDRs allowed inbound access (never use 0.0.0.0/0)."
  type        = list(string)
  default     = ["10.100.0.0/16"]
}

variable "vm_size" {
  description = "Azure VM SKU."
  type        = string
  default     = "Standard_D2s_v5"
}

variable "admin_username" {
  description = "Linux VM admin username."
  type        = string
  default     = "azureadmin"
}

variable "ssh_public_key" {
  description = "SSH public key for VM authentication (pass via TF_VAR_ssh_public_key or Key Vault)."
  type        = string
  sensitive   = true
}

variable "os_disk_size_gb" {
  description = "OS disk size in GB."
  type        = number
  default     = 64
}

variable "common_tags" {
  description = "Standard governance tags applied to all resources."
  type        = map(string)
  default     = {}
}
