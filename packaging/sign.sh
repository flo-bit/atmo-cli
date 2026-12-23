#!/bin/sh
set -eu
if [ "$(uname -s)" = Darwin ]; then
  codesign --force --sign - --identifier dev.atmo.cli dist/atmo
  codesign --verify --strict dist/atmo
fi
