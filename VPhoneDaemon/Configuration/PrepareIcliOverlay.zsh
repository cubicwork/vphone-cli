#!/bin/zsh
set -euo pipefail

# SwiftPM owns the pinned checkout. Compile the derived sources in its place.
sources="$1/SourcePackages/checkouts/icli/Sources/IcliKit/Apps"
output="$2"
/bin/mkdir -p "$output"
scratch="$(/usr/bin/mktemp -d "$output/derive.XXXXXX")"
trap '/bin/rm -rf "$scratch"' EXIT
/usr/bin/patch -s -f -F 0 -o "$scratch/ContainerInstallation.swift" "$sources/ContainerInstallation.swift" < "${0:a:h}/IcliContainer.patch"
/usr/bin/patch -s -f -F 0 -o "$scratch/base.swift" "$sources/Installation.swift" < "${0:a:h}/IcliInstallation.patch"
/bin/cat "$scratch/base.swift" "${0:a:h}/IcliSplitPayload.swift" "${0:a:h}/IcliBuildExtensions.swift" > "$scratch/Installation.swift"

overlay="$scratch/icli.json"
/usr/bin/plutil -create xml1 "$overlay"
/usr/bin/plutil -insert version -integer 0 "$overlay"
/usr/bin/plutil -insert roots -json '[{"type":"file"},{"type":"file"}]' "$overlay"
index=0
for file in ContainerInstallation.swift Installation.swift; do
    /usr/bin/plutil -insert "roots.$index.name" -string "$sources/$file" "$overlay"
    /usr/bin/plutil -insert "roots.$index.external-contents" -string "$output/$file" "$overlay"
    index=$((index + 1))
done
/usr/bin/plutil -convert json "$overlay"
for file in ContainerInstallation.swift Installation.swift icli.json; do
    if ! /usr/bin/cmp -s "$scratch/$file" "$output/$file"; then
        /bin/mv -f "$scratch/$file" "$output/$file"
    fi
done
