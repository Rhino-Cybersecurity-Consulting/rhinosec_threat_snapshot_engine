#!/usr/bin/env bash
# One-time Azure bootstrap: Container Apps + ACR + PostgreSQL Flexible Server.
# Review every value first. Requires: az login, and the containerapp extension (az extension add -n containerapp).
set -euo pipefail

: "${RG:=rg-rhinosec-snapshot}"
: "${LOCATION:=eastus2}"                 # pick a region close to your users that offers Container Apps
: "${ACR:=rhinosecsnapshotacr}"          # globally unique, lowercase alphanumeric
: "${PG:=rhinosec-snapshot-pg}"          # globally unique
: "${ENV_NAME:=rhinosec-snapshot-env}"
: "${APP:=snapshot-api}"
: "${PG_ADMIN:=snapshotadmin}"
: "${PG_PASSWORD:?Set PG_PASSWORD (use a long random value)}"
: "${AUTH_AUTHORITY:?e.g. https://login.microsoftonline.com/<tenant-id>/v2.0}"
: "${AUTH_AUDIENCE:?e.g. api://<api-app-client-id>}"
: "${CORS_ORIGIN:=https://www.rhinosec.sbs}"

az group create -n "$RG" -l "$LOCATION"
az acr create -g "$RG" -n "$ACR" --sku Basic --admin-enabled false

az postgres flexible-server create -g "$RG" -n "$PG" -l "$LOCATION" \
  --admin-user "$PG_ADMIN" --admin-password "$PG_PASSWORD" \
  --sku-name Standard_B1ms --tier Burstable --version 16 --storage-size 32 \
  --public-access 0.0.0.0        # allows Azure services only; move to VNet + private endpoint when you can
az postgres flexible-server db create -g "$RG" -s "$PG" -d snapshot

az containerapp env create -g "$RG" -n "$ENV_NAME" -l "$LOCATION"

# Bootstrap with a placeholder image; CI replaces it with your build.
az containerapp create -g "$RG" -n "$APP" --environment "$ENV_NAME" \
  --image mcr.microsoft.com/k8se/quickstart:latest --target-port 8080 --ingress external \
  --min-replicas 1 --max-replicas 2 --system-assigned \
  --secrets "db-conn=Host=$PG.postgres.database.azure.com;Database=snapshot;Username=$PG_ADMIN;Password=$PG_PASSWORD;Ssl Mode=Require" \
            "shodan-key=" "censys-id=" "censys-secret=" \
  --env-vars "ConnectionStrings__Default=secretref:db-conn" \
             "Auth__Authority=$AUTH_AUTHORITY" "Auth__Audience=$AUTH_AUDIENCE" \
             "Cors__Origins__0=$CORS_ORIGIN" \
             "ThirdParty__ShodanApiKey=secretref:shodan-key" \
             "ThirdParty__CensysApiId=secretref:censys-id" \
             "ThirdParty__CensysApiSecret=secretref:censys-secret"

# Let the app pull from ACR with its managed identity.
PRINCIPAL=$(az containerapp show -g "$RG" -n "$APP" --query identity.principalId -o tsv)
ACR_ID=$(az acr show -g "$RG" -n "$ACR" --query id -o tsv)
az role assignment create --assignee "$PRINCIPAL" --role AcrPull --scope "$ACR_ID"
az containerapp registry set -g "$RG" -n "$APP" --server "$ACR.azurecr.io" --identity system

echo "API URL: https://$(az containerapp show -g "$RG" -n "$APP" --query properties.configuration.ingress.fqdn -o tsv)"
