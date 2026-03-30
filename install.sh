#!/bin/bash
# Install k8s-netpol-analyzer to ~/bin

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="$HOME/bin"

mkdir -p "$BIN_DIR"

chmod +x "$SCRIPT_DIR/k8s_netpol_analyzer.py"
ln -sf "$SCRIPT_DIR/k8s_netpol_analyzer.py" "$BIN_DIR/k8s-netpol-analyzer"

echo "Installed k8s-netpol-analyzer to $BIN_DIR/k8s-netpol-analyzer"
echo ""
echo "Usage:"
echo "  k8s-netpol-analyzer                    # Summary with security issues"
echo "  k8s-netpol-analyzer exposed            # Find pods without NetworkPolicy"
echo "  k8s-netpol-analyzer policies           # List all NetworkPolicies"
echo "  k8s-netpol-analyzer risks              # Security risk analysis"
echo "  k8s-netpol-analyzer detail <policy>    # Deep dive into specific policy"
echo "  k8s-netpol-analyzer unused             # Find orphaned policies"
echo "  k8s-netpol-analyzer --json             # JSON output for scripting"
