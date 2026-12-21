#!/usr/bin/env bash
# AutoVAPT setup for Kali / Debian / Linux: venv + deps + Nuclei.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
echo "==> AutoVAPT setup (Linux/Kali)"

PY="${PYTHON:-python3}"
if ! command -v "$PY" >/dev/null 2>&1; then
  echo "Python 3.9+ is required. Install it (e.g. sudo apt install -y python3 python3-venv python3-pip)." >&2
  exit 1
fi
echo "    Found $($PY --version)"

if [ ! -d ".venv" ]; then
  echo "==> Creating virtual environment (.venv)"
  "$PY" -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate

echo "==> Installing Python dependencies"
pip install --upgrade pip >/dev/null
pip install -r requirements.txt
pip install -e . >/dev/null
echo "    Dependencies installed."

# --- Nuclei ---
if command -v nuclei >/dev/null 2>&1; then
  echo "    Nuclei already installed: $(command -v nuclei)"
else
  echo "==> Installing Nuclei"
  bash "$ROOT/scripts/install_tools.sh" || {
    echo "    Automatic Nuclei install failed. Install manually:"
    echo "      sudo apt install -y nuclei        # Kali"
    echo "      OR  go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  }
fi

echo ""
echo "==> Setup complete."
echo "Activate the venv and scan:"
echo "    source .venv/bin/activate"
echo "    autovapt https://your-authorized-target --i-am-authorized"
echo "Or try the bundled lab:"
echo "    python labs/vulnerable_app.py --port 5000 &"
echo "    autovapt http://127.0.0.1:5000 --i-am-authorized"
