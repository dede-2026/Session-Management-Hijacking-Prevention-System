#!/usr/bin/env bash
set -e

echo "================================================"
echo " Session Management and Hijacking Prevention"
echo "================================================"
echo ""

# Resolve script directory
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

# Find python
PYTHON=""
for cmd in python3 python; do
    if command -v "$cmd" &>/dev/null; then
        PYTHON="$cmd"
        break
    fi
done

if [ -z "$PYTHON" ]; then
    echo "[ERROR] Python not found. Install it:"
    echo "  macOS : brew install python"
    echo "  Ubuntu: sudo apt install python3 python3-pip python3-venv"
    exit 1
fi

echo "Using: $($PYTHON --version)"
echo ""

# Create virtual environment if missing
if [ ! -d ".venv" ]; then
    echo "Creating virtual environment..."
    $PYTHON -m venv .venv
fi

# Activate virtual environment
echo "Activating virtual environment..."
source .venv/bin/activate

# Automatically deactivate on exit
cleanup() {
    if command -v deactivate &>/dev/null; then
        deactivate
    fi
}
trap cleanup EXIT INT TERM

# Create logs dir
mkdir -p logs

# Install deps
echo "Installing dependencies..."
python -m pip install --upgrade pip --quiet --disable-pip-version-check
python -m pip install -r requirements.txt --quiet

echo ""
echo "Starting server at http://127.0.0.1:5000"
echo "Press Ctrl+C to stop."
echo ""

python app.py