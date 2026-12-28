#!/usr/bin/env bash
# Offline deployment probe. No credentials or mailbox calls.
set -euo pipefail
: "${PDF_GUARD_HOME:?Set the private guard home}"
cd "$1"
test -f "$PDF_GUARD_HOME/attachment-policy.json"
env -i HOME="$PDF_GUARD_HOME" GUARD_AI_ENABLED=1 GUARD_EXCLUDE_TERMS=synthetic \
  "$(command -v node)" guard/smoke.mjs --pdfs
node --input-type=module - "$PDF_GUARD_HOME" <<'JS'
import { config } from './guard/attachment.mjs';
import { execFileSync } from 'node:child_process';
const policy = config(process.argv[2]);
execFileSync(process.execPath,['--test','guard/attachment.test.mjs','guard/attachment-risk.test.mjs'], {
  env:{TEST_PDF_PARSER:policy.parser,TEST_PYTHON:policy.python}, stdio:'inherit',
});
JS
