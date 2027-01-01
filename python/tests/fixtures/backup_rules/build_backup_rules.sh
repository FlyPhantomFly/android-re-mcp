#!/usr/bin/env bash
# Build the GAP-20 backup-rule fixtures (backup_rules/<case>/ -> <case>.apk) with the code-check fixture builder.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FIXTURE_DIR="$here" exec "$here/../code_checks/build_code_check_fixtures.sh" "$@"
