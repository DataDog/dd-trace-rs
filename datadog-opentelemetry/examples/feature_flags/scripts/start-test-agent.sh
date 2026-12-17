#!/usr/bin/env bash

# Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
# SPDX-License-Identifier: Apache-2.0

# Starts the Datadog APM test agent on localhost:8126. It stands in for a real
# Agent: it serves Remote Configuration and records the exposures it receives.

set -euo pipefail

docker rm -f dd-test-agent >/dev/null 2>&1 || true
docker run -d --rm --name dd-test-agent -p 8126:8126 \
    ghcr.io/datadog/dd-apm-test-agent/ddapm-test-agent:latest >/dev/null

echo "Waiting for the test agent on http://localhost:8126 ..."
for _ in $(seq 1 30); do
    if curl -sf http://localhost:8126/info >/dev/null; then
        echo "Test agent ready. Stop it with: docker rm -f dd-test-agent"
        exit 0
    fi
    sleep 1
done
echo "Test agent did not start" >&2
exit 1
