# Kubernetes NetworkPolicy Analyzer

CLI tool for auditing Kubernetes NetworkPolicy configurations. Identifies security gaps, exposed pods, overly permissive policies, and misconfigurations.

## Features

- **🔍 Exposed Pod Detection:** Find pods without NetworkPolicy protection
- **📊 Policy Inventory:** List all NetworkPolicies with configuration details
- **🚨 Security Analysis:** Detect overly permissive rules and misconfigurations
- **🔎 Deep Dive:** Detailed view of specific policies with matching pods
- **👻 Unused Detection:** Find NetworkPolicies with no matching pods
- **📋 Multiple Output Formats:** Terminal (colorized), JSON, Markdown
- **🚦 CI/CD Friendly:** Exit codes (0=healthy, 1=warning, 2=critical, 3=error)
- **⚡ Parallel Fetching:** Fast concurrent API queries
- **⚙️ Zero Dependencies:** Pure Python stdlib

## Installation

```bash
./install.sh
```

This creates a symlink at `~/bin/k8s-netpol-analyzer`.

## Usage

```bash
# Summary with security issues (default)
k8s-netpol-analyzer

# Find pods without NetworkPolicy protection
k8s-netpol-analyzer exposed

# List all NetworkPolicies with details
k8s-netpol-analyzer policies

# Detailed security risk analysis
k8s-netpol-analyzer risks

# Deep dive into a specific policy
k8s-netpol-analyzer detail default/my-policy
k8s-netpol-analyzer detail my-policy  # searches all namespaces

# Find unused/orphaned NetworkPolicies
k8s-netpol-analyzer unused

# JSON output for scripting
k8s-netpol-analyzer --json

# Markdown report
k8s-netpol-analyzer --markdown

# Save report to file
k8s-netpol-analyzer --markdown -o netpol-report.md
```

## Sample Output

```
Kubernetes NetworkPolicy Analysis
============================================================

Overview
----------------------------------------
  NetworkPolicies: 12
  Namespaces with policies: 5/14
  Pods covered: 45/99 (45%)
  Pods exposed: 54 (⚠️  no policy)

Security Issues
----------------------------------------
  🔴 Critical: 3
    • Allows ingress from anywhere (no from clause)
    • Allows egress to anywhere (no to clause)
  🟡 Warning: 5
    • No egress rules defined (K8s default allows all egress)

👻 Unused Policies
----------------------------------------
  2 NetworkPolicies with no matching pods

============================================================
Status: NEEDS ATTENTION
```

## Security Checks

The analyzer detects:

### Critical Issues
- **Allow-all ingress:** Rules without `from` clause allow traffic from anywhere
- **Allow-all egress:** Rules without `to` clause allow traffic to anywhere
- **Exposed pods in sensitive namespaces:** Pods in kube-system, istio-system, etc. without NetworkPolicy

### Warnings
- **Missing egress rules:** Policies without egress rules default to allow-all egress
- **Overly broad selectors:** Empty podSelector targets all pods in namespace
- **Wide namespace selectors:** Empty namespaceSelector allows all namespaces
- **Exposed pods:** Pods without any NetworkPolicy protection (non-sensitive namespaces)

### Info
- **Deny-all policies:** Empty ingress/egress arrays that intentionally isolate pods

## Sensitive Namespaces

Pods without NetworkPolicy protection in these namespaces are flagged as **critical**:

- `kube-system`, `kube-public`, `kube-node-lease`
- `istio-system`, `cert-manager`, `ingress-nginx`
- `monitoring`, `prometheus`, `grafana`
- `argocd`, `flux-system`, `tekton-pipelines`
- `vault`, `external-secrets`, `sealed-secrets`

## Exit Codes

- `0` - No issues found (healthy)
- `1` - Warnings present (no critical issues)
- `2` - Critical issues found
- `3` - Error (kubectl unavailable, API errors)

## Use Cases

- **Security Audits:** Identify pods with no network isolation
- **Compliance:** Document NetworkPolicy coverage for auditors
- **Troubleshooting:** Understand what policies apply to specific pods
- **Cleanup:** Find and remove unused NetworkPolicies
- **CI/CD:** Automated NetworkPolicy validation in pipelines

## Technical Details

- **Python 3.8+** required
- **kubectl** must be configured with cluster access
- Uses `kubectl get` with JSON output for data gathering
- Parallel API queries using ThreadPoolExecutor
- No external Python dependencies

## Related Tools

- [k8s-rbac-analyzer](https://github.com/wortmanb/k8s-rbac-analyzer) - RBAC security auditing
- [k8s-resource-analyzer](https://github.com/wortmanb/k8s-resource-analyzer) - Resource usage analysis
- [k8s-secret-analyzer](https://github.com/wortmanb/k8s-secret-analyzer) - Secret management auditing

## License

MIT
