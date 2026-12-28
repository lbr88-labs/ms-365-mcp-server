#!/usr/bin/env bash
# Offline deployment probe. No credentials or mailbox calls.
set -euo pipefail
: "${RECEIPT_GUARD_HOME:?Set the private guard home}"
cd "$1"
test -f "$RECEIPT_GUARD_HOME/receipt-policy.json"
env -i HOME="$RECEIPT_GUARD_HOME" GUARD_AI_ENABLED=1 GUARD_EXCLUDE_TERMS=synthetic \
  "$(command -v node)" guard/smoke.mjs --receipts
node --input-type=module - "$RECEIPT_GUARD_HOME" <<'JS'
import { config } from './guard/receipt.mjs';
import { execFileSync } from 'node:child_process';
const policy = config(process.argv[2]);
execFileSync(process.execPath,['--test','guard/receipt.test.mjs'], {
  env:{TEST_RECEIPT_PARSER:policy.parser,TEST_PYTHON:policy.python}, stdio:'inherit',
});
JS
