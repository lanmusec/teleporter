#!/bin/bash
# Double-clickable wrapper for uninstall-macos.sh. Keep this file next to the
# shell script when copying the uninstaller elsewhere.
set -u
HERE=$(cd -- "$(dirname -- "$0")" && pwd)
"$HERE/uninstall-macos.sh" "$@"
status=$?
if [ -t 0 ] && [ -t 1 ] && [ "${TPORTER_UNINSTALL_NO_PAUSE:-0}" != '1' ]; then
  printf '\nPress Enter to close this window...'
  read -r _
fi
exit "$status"
