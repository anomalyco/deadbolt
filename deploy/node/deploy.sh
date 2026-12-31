#!/usr/bin/env bash
# Deploy the hosted deadbolt blind node to an Inferno stage (opt-in; see README.md for what Inferno still needs).
#   ./deploy/node/deploy.sh dev
#   ./deploy/node/deploy.sh production
# Runs under the per-app least-privilege IAM role (inferno-<stage>-deploy-deadbolt-node):
#   - CI: GitHub OIDC (aws-actions/configure-aws-credentials sets AWS_SESSION_TOKEN).
#   - Local: assumes the role via AWS_PROFILE=anomaly-<stage> and unsets AWS_PROFILE.
set -euo pipefail
STAGE="${1:?usage: ./deploy/node/deploy.sh <dev|production> [thermite apply args...]}"
shift
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/../.." && pwd)"
case "$STAGE" in
  dev)
    PROFILE="anomaly-dev"
    ROLE_ARN="arn:aws:iam::438095551154:role/inferno-dev-deploy-deadbolt-node"
    export THERMITE_BACKEND="s3://anomaly-thermite-dev/deadbolt-node?region=us-east-1&kms=alias/thermite/inferno"
    ;;
  production)
    PROFILE="anomaly-production"
    ROLE_ARN="arn:aws:iam::161170470658:role/inferno-production-deploy-deadbolt-node"
    export THERMITE_BACKEND="s3://anomaly-thermite-production/deadbolt-node?region=us-east-1&kms=alias/thermite/inferno"
    ;;
  *) echo "unknown stage: $STAGE (expected dev or production)" >&2; exit 2 ;;
esac
if [[ -z "${AWS_SESSION_TOKEN:-}" ]]; then
  read -r AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN < <(
    AWS_PROFILE="$PROFILE" aws sts assume-role \
      --role-arn "$ROLE_ARN" \
      --role-session-name local-deploy \
      --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' \
      --output text
  )
  export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
  export AWS_REGION=us-east-1
  unset AWS_PROFILE
fi

if [[ -z "${BLOOD:-}" ]]; then
  tc_dir="$(bash "$ROOT/scripts/install-toolchain.sh")"
  export PATH="$tc_dir:$PATH"
fi

exec thermite apply --stage "$STAGE" --dir "$DIR" --yes "$@"