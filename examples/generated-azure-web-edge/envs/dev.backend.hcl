# Remote state backend config for environment: dev
# Usage: terraform init -backend-config=envs/dev.backend.hcl
resource_group_name  = "rg-tfstate-platform"
storage_account_name = "sttfstateplatform01"
container_name       = "tfstate"
key                  = "azure-web-edge/dev/terraform.tfstate"
