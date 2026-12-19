#!/bin/sh
set -eu

base=$(CDPATH='' cd -P -- "$(dirname -- "$0")" && pwd)
exec python3 -I -S -B -X utf8 "$base/install.py" "$@"
