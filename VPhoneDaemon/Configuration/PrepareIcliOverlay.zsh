#!/bin/zsh
set -euo pipefail

# SwiftPM owns the pinned checkout. Compile one derived source in its place
# without modifying the package or the app's embedded bundles.
source_file="$1/SourcePackages/checkouts/icli/Sources/IcliKit/Apps/ContainerInstallation.swift"
output="$2"
replacement="$output/ContainerInstallation.swift"
/bin/mkdir -p "$output"
scratch="$(/usr/bin/mktemp -d "$output/derive.XXXXXX")"
trap '/bin/rm -rf "$scratch"' EXIT
/usr/bin/patch -s -f -F 0 -o "$scratch/ContainerInstallation.swift" "$source_file" < "${0:a:h}/IcliContainer.patch"

overlay="$scratch/icli.json"
/usr/bin/plutil -create xml1 "$overlay"
/usr/bin/plutil -insert version -integer 0 "$overlay"
/usr/bin/plutil -insert roots -json '[{"type":"file"}]' "$overlay"
/usr/bin/plutil -insert roots.0.name -string "$source_file" "$overlay"
/usr/bin/plutil -insert roots.0.external-contents -string "$replacement" "$overlay"
/usr/bin/plutil -convert json "$overlay"
for file in ContainerInstallation.swift icli.json; do
    if ! /usr/bin/cmp -s "$scratch/$file" "$output/$file"; then
        /bin/mv -f "$scratch/$file" "$output/$file"
    fi
done
