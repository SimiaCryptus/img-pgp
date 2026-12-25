#!/usr/bin/env bash
# Build the Visual Key Protocol (img-pgp) WebAssembly Studio UI and deploy it to S3 + CloudFront.
#
# Usage:
#   ./deploy.sh                  # check, build wasm, deploy web/ to S3 + invalidate CloudFront
#   ./deploy.sh --infra          # also run terraform apply before deploying
#   SKIP_CHECK=1 ./deploy.sh     # skip cargo test / no_std / wasm parity checks
#
# Overridable via environment:
#   BUCKET           (default: img-pgp.cognotik.com)
#   DISTRIBUTION_ID  (default: auto-detected from terraform output or CloudFront alias)
set -euo pipefail

export AWS_PAGER=""
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

BUCKET="${S3_BUCKET:-${BUCKET:-img-pgp.cognotik.com}}"
DISTRIBUTION_ID="${CLOUDFRONT_DISTRIBUTION_ID:-${DISTRIBUTION_ID:-}}"
RUN_INFRA=0

for arg in "$@"; do
  case "$arg" in
    --no-recurse) ;; # leaf repo; accepted for uniform invocation
    --infra) RUN_INFRA=1 ;;
    -h|--help) sed -n '2,/^set -/{/^set -/!p;}' "$0"; exit 0 ;;
    *) echo "Unknown argument: $arg" >&2; exit 2 ;;
  esac
done

log() { printf '\n==> %s\n' "$*"; }
die() { echo "ERROR: $*" >&2; exit 1; }
require() { command -v "$1" >/dev/null 2>&1 || die "Required command not found: $1"; }

preflight() {
  require cargo
  require rustup
  require aws
  aws sts get-caller-identity >/dev/null 2>&1 || die "AWS credentials are not configured"

  if ! rustup target list --installed | grep -qx "wasm32-unknown-unknown"; then
    log "Installing rustup target wasm32-unknown-unknown"
    rustup target add wasm32-unknown-unknown || die "Failed to add wasm32-unknown-unknown target"
  fi
}

build_wasm() {
  log "Building web/vkp.wasm (wasm32-unknown-unknown release)"
  cargo build --release --target wasm32-unknown-unknown -p vkp-wasm
  cp target/wasm32-unknown-unknown/release/vkp_wasm.wasm web/vkp.wasm
  [[ -f web/vkp.wasm ]] || die "Build output missing: web/vkp.wasm"
  log "Built web/vkp.wasm ($(wc -c < web/vkp.wasm) bytes)"
}

check() {
  if [[ "${SKIP_CHECK:-0}" == "1" ]]; then
    log "Skipping checks (SKIP_CHECK=1)"
    return
  fi
  log "Running workspace tests and #![no_std] check"
  cargo test --workspace || die "Workspace tests failed"
  cargo check -p vkp-core --no-default-features || die "#![no_std] check failed"
  if command -v node >/dev/null 2>&1 && [[ -f scripts/test-wasm.mjs ]]; then
    log "Running WASM parity test against native test vectors"
    node scripts/test-wasm.mjs || die "WASM parity test failed"
  fi
}

infra() {
  require terraform
  log "Applying Terraform for ${BUCKET}"
  (cd terraform && terraform init -input=false && terraform apply -input=false -auto-approve)
}

resolve_distribution_id() {
  if [[ -n "$DISTRIBUTION_ID" ]]; then
    return
  fi
  if command -v terraform >/dev/null 2>&1 && [[ -d terraform ]]; then
    if [[ ! -d terraform/.terraform ]]; then
      (cd terraform && terraform init -input=false >/dev/null 2>&1) || true
    fi
    DISTRIBUTION_ID="$(cd terraform && terraform output -raw cloudfront_distribution_id 2>/dev/null || true)"
  fi
  if [[ -z "$DISTRIBUTION_ID" ]]; then
    DISTRIBUTION_ID="$(aws cloudfront list-distributions \
      --query "DistributionList.Items[?Aliases.Items && contains(Aliases.Items, '${BUCKET}')].Id | [0]" \
      --output text 2>/dev/null || true)"
    if [[ "$DISTRIBUTION_ID" == "None" ]]; then
      DISTRIBUTION_ID=""
    fi
  fi
}

deploy_assets() {
  log "Uploading web/ assets to s3://${BUCKET}/"

  # Upload vkp.wasm explicitly with application/wasm so WebAssembly.instantiateStreaming works
  aws s3 cp web/vkp.wasm "s3://${BUCKET}/vkp.wasm" \
    --content-type "application/wasm" \
    --cache-control "no-cache"

  # Sync remaining static site assets (excluding build script, wasm, and docs synced below)
  aws s3 sync web/ "s3://${BUCKET}/" \
    --delete \
    --exclude "build-wasm.sh" \
    --exclude "vkp.wasm" \
    --exclude "onboarding.md" \
    --exclude "docs/*" \
    --cache-control "no-cache"

  if [[ -f docs/onboarding.md ]]; then
    aws s3 cp docs/onboarding.md "s3://${BUCKET}/onboarding.md" \
      --content-type "text/markdown; charset=utf-8" \
      --cache-control "no-cache"
  fi

  if [[ -d docs ]]; then
    aws s3 sync docs/ "s3://${BUCKET}/docs/" \
      --exclude "*" \
      --include "*.md" \
      --content-type "text/markdown; charset=utf-8" \
      --cache-control "no-cache"
  fi

  if [[ -f logo.svg ]]; then
    aws s3 cp logo.svg "s3://${BUCKET}/logo.svg" \
      --content-type "image/svg+xml" \
      --cache-control "public,max-age=86400"
  fi
}

invalidate() {
  resolve_distribution_id
  if [[ -n "$DISTRIBUTION_ID" ]]; then
    log "Invalidating CloudFront distribution ${DISTRIBUTION_ID}"
    aws cloudfront create-invalidation \
      --no-cli-pager \
      --distribution-id "$DISTRIBUTION_ID" \
      --paths "/*" \
      --query 'Invalidation.Id' --output text
  else
    log "WARN: CloudFront distribution ID not found; skipped invalidation"
  fi
}

main() {
  preflight
  ./fixup.sh --no-recurse
  build_wasm
  check

  if [[ "$RUN_INFRA" == "1" ]]; then
    infra
  fi

  deploy_assets
  invalidate
  log "Deployed to https://${BUCKET}/"
}

main
