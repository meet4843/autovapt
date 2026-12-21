#!/usr/bin/env bash
# Install the latest Nuclei for Linux. Tries apt, then a release binary, then go install.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# 1) Kali/Debian package
if command -v apt-get >/dev/null 2>&1; then
  if sudo apt-get install -y nuclei >/dev/null 2>&1; then
    echo "    Installed nuclei via apt: $(command -v nuclei)"; exit 0
  fi
fi

# 2) Official release binary
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) A="amd64" ;;
  aarch64|arm64) A="arm64" ;;
  *) A="amd64" ;;
esac
dest="$ROOT/.tools/nuclei"
mkdir -p "$dest/bin"
echo "==> Fetching latest Nuclei release (linux_${A})"
url="$(curl -fsSL https://api.github.com/repos/projectdiscovery/nuclei/releases/latest \
      | grep -Eo 'https://[^"]*linux_'"${A}"'\.zip' | head -1 || true)"
if [ -n "${url:-}" ]; then
  curl -fsSL "$url" -o "$dest/nuclei.zip"
  unzip -o "$dest/nuclei.zip" -d "$dest/bin" >/dev/null
  chmod +x "$dest/bin/nuclei"
  echo "    Nuclei installed: $dest/bin/nuclei"
  echo "    Add it to PATH or pass --nuclei-path $dest/bin/nuclei"
  exit 0
fi

# 3) go install
if command -v go >/dev/null 2>&1; then
  go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
  echo "    Installed nuclei via go (ensure \$GOPATH/bin is on PATH)."
  exit 0
fi

echo "Could not install nuclei automatically." >&2
exit 1
