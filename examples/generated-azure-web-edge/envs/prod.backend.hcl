# Remote state backend config for environment: prod
# Usage: terraform init -backend-config=envs/prod.backend.hcl
resource_group_name  = "rg-tfstate-platform"
storage_account_name = "sttfstateplatform01"
container_name       = "tfstate"
key                  = "azure-web-edge/prod/terraform.tfstate"
