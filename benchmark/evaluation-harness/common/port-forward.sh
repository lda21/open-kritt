#!/usr/bin/env bash
# Run on YOUR computer (macOS/Linux). Needs AWS CLI v2 + Session Manager plugin.
# Usage: AWS_PROFILE=<your-sso-profile> INSTANCE=<ec2-instance-id> [REGION=us-east-1] ./port-forward.sh
set -euo pipefail
INSTANCE=${INSTANCE:?set INSTANCE to the EC2 instance id}
REGION=${REGION:-us-east-1}
PORT=${PORT:-5173}
command -v session-manager-plugin >/dev/null || { echo "Install the Session Manager plugin first: https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html"; exit 1; }
aws sts get-caller-identity >/dev/null 2>&1 || aws sso login
( sleep 4; (command -v open >/dev/null && open "http://localhost:$PORT") || (command -v xdg-open >/dev/null && xdg-open "http://localhost:$PORT") || true ) &
exec aws ssm start-session --region "$REGION" --target "$INSTANCE" \
  --document-name AWS-StartPortForwardingSession \
  --parameters "{\"portNumber\":[\"5173\"],\"localPortNumber\":[\"$PORT\"]}"
