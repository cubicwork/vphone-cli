#!/bin/zsh
set -euo pipefail

# Builds the VPhone scheme (AGENTS.md Quick Reference) into <repo>/.build/XcodeBundle and prints the bundle path.
# With --archive, print the path to .build/<base version>-<git sha>.zip instead.
# The build log goes to .build/build-bundle.log; on failure the last error lines are printed and the exit is 1.
# A rebuild that changes vphone-vm's cdhash needs: sudo <bundle>/Contents/MacOS/vphone-escalator allow <bundle>/Contents/MacOS/vphone-vm

root=${0:a:h:h}
if (( $# > 1 )) || [[ $# == 1 && "$1" != --archive ]]; then
  print -u2 "usage: $0 [--archive]"
  exit 2
fi
log=$root/.build/build-bundle.log
mkdir -p "$root/.build"
cd "$root"
if ! xcodebuild -workspace VPhone.xcworkspace -scheme VPhone -configuration Debug \
        -destination 'platform=macOS,arch=arm64' -derivedDataPath .build/XcodeBundle build > "$log" 2>&1; then
  grep -E 'error:' "$log" | sort -u | head -20 >&2
  print -u2 "build failed; see $log"
  exit 1
fi
bundle="$root/.build/XcodeBundle/Build/Products/Debug/VPhone.bundle"
if [[ ${1:-} == --archive ]]; then
  info="$bundle/Contents/Info.plist"
  version=$(/usr/bin/plutil -extract CFBundleShortVersionString raw "$info")
  name=$(/usr/bin/plutil -extract CFBundleName raw "$info")
  if [[ "$name" != "$version-$(git rev-parse --short=8 HEAD)" ]] || [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
    print -u2 "Archive requires a clean build of the current commit."
    exit 1
  fi
  # The helper expects VPhone.bundle at the root of the archive.
  /usr/bin/ditto -c -k --keepParent "$bundle" "$root/.build/$name.zip"
  print -r -- "$root/.build/$name.zip"
else
  print -r -- "$bundle"
fi
