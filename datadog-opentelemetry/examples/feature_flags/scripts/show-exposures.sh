#!/usr/bin/env bash

# Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
# SPDX-License-Identifier: Apache-2.0

# Prints the exposure events the test agent has received.

set -euo pipefail

requests="$(curl -sf http://localhost:8126/test/session/requests)"
python3 -c '
import base64, json, sys
count = 0
for request in json.loads(sys.argv[1]):
    if not request["url"].endswith("/evp_proxy/v2/api/v2/exposures"):
        continue
    payload = json.loads(base64.b64decode(request["body"]))
    service = payload["context"].get("service")
    for e in payload["exposures"]:
        count += 1
        flag, subject = e["flag"]["key"], e["subject"]["id"]
        variant, allocation = e["variant"]["key"], e["allocation"]["key"]
        print(f"{service}: {flag:<13} subject={subject:<6} variant={variant:<6} allocation={allocation}")
print(f"{count} exposure(s) received")
' "$requests"
