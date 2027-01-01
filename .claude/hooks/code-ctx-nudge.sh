#!/usr/bin/env bash
# PreToolUse hook (Grep, Bash): when a Grep / `rg` call looks up a code symbol, add a short
# reminder that `scripts/code-ctx` (or its MCP tools) answers it with AST-accurate, compact output.
# The payload is JSON, so a tab after `rg` normally arrives as the two characters \t.
# Never blocks unless TC_CODE_CTX_STRICT=1. Literal, string, config and docs searches stay silent.
input=$(cat)
case "$input" in
  *'"Grep"'* | *'rg '* | *'rg\t'* | *$'rg\t'*) ;;
  *) exit 0 ;;
esac
command -v node >/dev/null 2>&1 || exit 0
repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
printf '%s' "$input" | node "$repo_dir/scripts/code-ctx.mjs" hook-nudge --cmd scripts/code-ctx 2>/dev/null
exit 0
