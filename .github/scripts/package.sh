#!/usr/bin/env bash
# Keep all release files at the archive root under the package name. The updater rejects subdirectories.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
package="$1"
os="$2"
notices=(NOTICE THIRD-PARTY-LICENSES.md)
if [[ -f "$root/LICENSE" ]]; then notices+=(LICENSE); fi
for file in VERSION README.md UPSTREAM_COMMIT "${notices[@]}"; do
  test -s "$root/$file"
  cp "$root/$file" "build/$package/"
done
cp "$root/server/.env.example" "build/$package/config.env.example"
if [[ "$os" == windows ]]; then
  (cd build && zip -q -r "../dist/$package.zip" "$package")
else
  tar -C build -czf "dist/$package.tar.gz" "$package"
fi
for file in "${notices[@]}"; do
  if [[ "$os" == windows ]]; then
    unzip -p "dist/$package.zip" "$package/$file" | cmp "$root/$file" -
  else
    tar -xOzf "dist/$package.tar.gz" "$package/$file" | cmp "$root/$file" -
  fi
done
