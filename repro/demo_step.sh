#!/usr/bin/env bash
# Print a prompt line, then run the command for real (used for terminal recordings).
printf '\033[1;32m$\033[0m %s\n' "$*"
eval "$@"
code=$?
printf '\033[2m[exit %s]\033[0m\n' "$code"
exit 0
