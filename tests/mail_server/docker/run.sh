#!/usr/bin/env bash
# Build and run the protocol harness. Requires Docker; no host services touched.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
IMAGE=${IMAGE:-cloudpanel-mail-stack-test:local}
docker build -q -t "$IMAGE" .
exec docker run --rm --name cloudpanel-mail-stack-test "$IMAGE"
