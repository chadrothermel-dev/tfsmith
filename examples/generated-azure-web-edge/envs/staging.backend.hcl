# Remote state backend config for environment: staging
# Usage: terraform init -backend-config=envs/staging.backend.hcl
resource_group_name  = "rg-tfstate-platform"
storage_account_name = "sttfstateplatform01"
container_name       = "tfstate"
key                  = "azure-web-edge/staging/terraform.tfstate"
