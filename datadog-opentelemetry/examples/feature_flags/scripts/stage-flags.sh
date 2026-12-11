#!/usr/bin/env bash

# Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
# SPDX-License-Identifier: Apache-2.0

# Makes the test agent serve a flag configuration through Remote Configuration.
# Usage: stage-flags.sh [v1|v2]   (default v1)

set -euo pipefail

version="${1:-v1}"
dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
file="${dir}/flags/${version}.json"

python3 - "$file" <<'PY' | curl -sf -X POST http://localhost:8126/test/session/responses/config/path \
    -H 'Content-Type: application/json' --data @- >/dev/null
import json, sys
with open(sys.argv[1]) as f:
    ufc = json.load(f)
print(json.dumps({"path": "datadog/2/FFE_FLAGS/local-sample/config", "msg": ufc}))
PY
echo "Staged ${file}. The tracer picks it up on its next Remote Config poll."
