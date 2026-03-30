#!/usr/bin/env python3
"""
Kubernetes NetworkPolicy Analyzer

CLI tool for auditing Kubernetes NetworkPolicy configurations. Identifies 
security gaps, exposed pods, overly permissive policies, and misconfigurations.

Usage:
    k8s-netpol-analyzer                    # Summary with security issues
    k8s-netpol-analyzer exposed            # Find pods without NetworkPolicy
    k8s-netpol-analyzer policies           # List all NetworkPolicies
    k8s-netpol-analyzer risks              # Security risk analysis
    k8s-netpol-analyzer detail <policy>    # Deep dive into specific policy
    k8s-netpol-analyzer unused             # Find orphaned policies
    k8s-netpol-analyzer --json             # JSON output
    k8s-netpol-analyzer --markdown         # Markdown report
"""

import argparse
import json
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple, Any

# ANSI colors
class Colors:
    RED = '\033[91m'
    YELLOW = '\033[93m'
    GREEN = '\033[92m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    MAGENTA = '\033[95m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    RESET = '\033[0m'

# Disable colors when not a TTY
if not sys.stdout.isatty():
    for attr in dir(Colors):
        if not attr.startswith('_'):
            setattr(Colors, attr, '')


# Sensitive namespaces that should always have NetworkPolicies
SENSITIVE_NAMESPACES = {
    'kube-system', 'kube-public', 'kube-node-lease',
    'istio-system', 'cert-manager', 'ingress-nginx',
    'monitoring', 'prometheus', 'grafana',
    'argocd', 'flux-system', 'tekton-pipelines',
    'vault', 'external-secrets', 'sealed-secrets'
}


@dataclass
class PodSelector:
    """Pod selector from NetworkPolicy."""
    match_labels: Dict[str, str] = field(default_factory=dict)
    match_expressions: List[Dict[str, Any]] = field(default_factory=list)
    
    def is_empty(self) -> bool:
        """Check if selector matches all pods."""
        return not self.match_labels and not self.match_expressions
    
    def matches_pod(self, pod_labels: Dict[str, str]) -> bool:
        """Check if this selector matches a pod's labels."""
        if self.is_empty():
            return True
        
        # Check match_labels
        for key, value in self.match_labels.items():
            if pod_labels.get(key) != value:
                return False
        
        # Check match_expressions
        for expr in self.match_expressions:
            key = expr.get('key', '')
            operator = expr.get('operator', '')
            values = expr.get('values', [])
            pod_value = pod_labels.get(key)
            
            if operator == 'In':
                if pod_value not in values:
                    return False
            elif operator == 'NotIn':
                if pod_value in values:
                    return False
            elif operator == 'Exists':
                if key not in pod_labels:
                    return False
            elif operator == 'DoesNotExist':
                if key in pod_labels:
                    return False
        
        return True
    
    def summary(self) -> str:
        """Return a human-readable summary."""
        if self.is_empty():
            return "<all pods>"
        
        parts = []
        for key, value in self.match_labels.items():
            parts.append(f"{key}={value}")
        
        for expr in self.match_expressions:
            key = expr.get('key', '')
            operator = expr.get('operator', '')
            values = expr.get('values', [])
            if operator == 'In':
                parts.append(f"{key} in ({','.join(values)})")
            elif operator == 'NotIn':
                parts.append(f"{key} not in ({','.join(values)})")
            elif operator == 'Exists':
                parts.append(f"{key} exists")
            elif operator == 'DoesNotExist':
                parts.append(f"{key} does not exist")
        
        return ', '.join(parts) if parts else "<all pods>"


@dataclass
class NetworkPolicyPeer:
    """Peer specification for ingress/egress rules."""
    pod_selector: Optional[PodSelector] = None
    namespace_selector: Optional[PodSelector] = None
    ip_block: Optional[Dict[str, Any]] = None
    
    def is_allow_all(self) -> bool:
        """Check if this peer allows all traffic."""
        # Empty peer with no selectors or IP block = allow all
        if self.pod_selector is None and self.namespace_selector is None and self.ip_block is None:
            return True
        return False
    
    def is_allow_all_namespaces(self) -> bool:
        """Check if this allows all namespaces."""
        if self.namespace_selector is not None and self.namespace_selector.is_empty():
            return True
        return False
    
    def summary(self) -> str:
        """Return a human-readable summary."""
        parts = []
        
        if self.ip_block:
            cidr = self.ip_block.get('cidr', '?')
            excepts = self.ip_block.get('except', [])
            if excepts:
                parts.append(f"IP: {cidr} (except {','.join(excepts)})")
            else:
                parts.append(f"IP: {cidr}")
        
        if self.namespace_selector is not None:
            if self.namespace_selector.is_empty():
                parts.append("namespaces: <all>")
            else:
                parts.append(f"namespaces: {self.namespace_selector.summary()}")
        
        if self.pod_selector is not None:
            if self.pod_selector.is_empty():
                parts.append("pods: <all>")
            else:
                parts.append(f"pods: {self.pod_selector.summary()}")
        
        return ' + '.join(parts) if parts else "<any>"


@dataclass
class NetworkPolicyPort:
    """Port specification."""
    protocol: str = "TCP"
    port: Optional[Any] = None  # Can be int or string (named port)
    end_port: Optional[int] = None
    
    def summary(self) -> str:
        """Return a human-readable summary."""
        if self.port is None:
            return f"{self.protocol}/*"
        elif self.end_port:
            return f"{self.protocol}/{self.port}-{self.end_port}"
        else:
            return f"{self.protocol}/{self.port}"


@dataclass
class NetworkPolicyRule:
    """Single ingress or egress rule."""
    peers: List[NetworkPolicyPeer] = field(default_factory=list)
    ports: List[NetworkPolicyPort] = field(default_factory=list)
    
    def is_allow_all(self) -> bool:
        """Check if this rule allows all traffic."""
        # No peers specified = allow all sources/destinations
        if not self.peers:
            return True
        # Check if any peer is allow-all
        return any(p.is_allow_all() for p in self.peers)


@dataclass 
class NetworkPolicy:
    """Kubernetes NetworkPolicy."""
    name: str
    namespace: str
    pod_selector: PodSelector
    ingress_rules: List[NetworkPolicyRule]
    egress_rules: List[NetworkPolicyRule]
    policy_types: List[str]  # ["Ingress"], ["Egress"], or ["Ingress", "Egress"]
    labels: Dict[str, str] = field(default_factory=dict)
    annotations: Dict[str, str] = field(default_factory=dict)
    
    def has_ingress(self) -> bool:
        """Check if policy defines ingress rules."""
        return "Ingress" in self.policy_types
    
    def has_egress(self) -> bool:
        """Check if policy defines egress rules."""
        return "Egress" in self.policy_types
    
    def is_deny_all_ingress(self) -> bool:
        """Check if this denies all ingress (empty ingress array)."""
        return self.has_ingress() and len(self.ingress_rules) == 0
    
    def is_deny_all_egress(self) -> bool:
        """Check if this denies all egress (empty egress array)."""
        return self.has_egress() and len(self.egress_rules) == 0
    
    def targets_all_pods(self) -> bool:
        """Check if policy targets all pods in namespace."""
        return self.pod_selector.is_empty()


@dataclass
class Pod:
    """Kubernetes Pod."""
    name: str
    namespace: str
    labels: Dict[str, str]
    phase: str  # Running, Pending, etc.
    node: Optional[str] = None
    
    def is_running(self) -> bool:
        """Check if pod is running."""
        return self.phase == "Running"


@dataclass
class SecurityIssue:
    """Security finding."""
    severity: str  # critical, warning, info
    category: str
    resource_type: str
    resource_name: str
    namespace: Optional[str]
    description: str
    details: str = ""


def run_kubectl(args: List[str], timeout: int = 30) -> Tuple[bool, str]:
    """Run kubectl command and return (success, output)."""
    try:
        result = subprocess.run(
            ['kubectl'] + args,
            capture_output=True,
            text=True,
            timeout=timeout
        )
        if result.returncode != 0:
            return False, result.stderr.strip()
        return True, result.stdout.strip()
    except subprocess.TimeoutExpired:
        return False, "Command timed out"
    except FileNotFoundError:
        return False, "kubectl not found"
    except Exception as e:
        return False, str(e)


def get_namespaces() -> List[str]:
    """Fetch all namespace names."""
    success, output = run_kubectl(['get', 'namespaces', '-o', 'json'])
    if not success:
        return []
    
    try:
        data = json.loads(output)
        return [item['metadata']['name'] for item in data.get('items', [])]
    except json.JSONDecodeError:
        return []


def parse_pod_selector(selector_dict: Optional[Dict]) -> PodSelector:
    """Parse a pod/namespace selector from JSON."""
    if selector_dict is None:
        return PodSelector()
    
    return PodSelector(
        match_labels=selector_dict.get('matchLabels', {}),
        match_expressions=selector_dict.get('matchExpressions', [])
    )


def parse_peer(peer_dict: Dict) -> NetworkPolicyPeer:
    """Parse a network policy peer from JSON."""
    return NetworkPolicyPeer(
        pod_selector=parse_pod_selector(peer_dict.get('podSelector')) if 'podSelector' in peer_dict else None,
        namespace_selector=parse_pod_selector(peer_dict.get('namespaceSelector')) if 'namespaceSelector' in peer_dict else None,
        ip_block=peer_dict.get('ipBlock')
    )


def parse_port(port_dict: Dict) -> NetworkPolicyPort:
    """Parse a port specification from JSON."""
    return NetworkPolicyPort(
        protocol=port_dict.get('protocol', 'TCP'),
        port=port_dict.get('port'),
        end_port=port_dict.get('endPort')
    )


def parse_rule(rule_dict: Dict, is_ingress: bool) -> NetworkPolicyRule:
    """Parse an ingress or egress rule from JSON."""
    peers = []
    ports = []
    
    peer_key = 'from' if is_ingress else 'to'
    for peer_dict in rule_dict.get(peer_key, []):
        peers.append(parse_peer(peer_dict))
    
    for port_dict in rule_dict.get('ports', []):
        ports.append(parse_port(port_dict))
    
    return NetworkPolicyRule(peers=peers, ports=ports)


def get_network_policies() -> List[NetworkPolicy]:
    """Fetch all NetworkPolicies across namespaces."""
    success, output = run_kubectl(['get', 'networkpolicies', '-A', '-o', 'json'])
    if not success:
        return []
    
    policies = []
    try:
        data = json.loads(output)
        for item in data.get('items', []):
            metadata = item.get('metadata', {})
            spec = item.get('spec', {})
            
            # Parse ingress rules
            ingress_rules = []
            for rule_dict in spec.get('ingress', []) or []:
                ingress_rules.append(parse_rule(rule_dict, is_ingress=True))
            
            # Parse egress rules
            egress_rules = []
            for rule_dict in spec.get('egress', []) or []:
                egress_rules.append(parse_rule(rule_dict, is_ingress=False))
            
            # Determine policy types
            policy_types = spec.get('policyTypes', [])
            if not policy_types:
                # Default: Ingress if ingress rules exist, or if no egress rules
                policy_types = ['Ingress']
                if spec.get('egress') is not None:
                    policy_types.append('Egress')
            
            policies.append(NetworkPolicy(
                name=metadata.get('name', ''),
                namespace=metadata.get('namespace', 'default'),
                pod_selector=parse_pod_selector(spec.get('podSelector')),
                ingress_rules=ingress_rules,
                egress_rules=egress_rules,
                policy_types=policy_types,
                labels=metadata.get('labels', {}),
                annotations=metadata.get('annotations', {})
            ))
    except json.JSONDecodeError:
        pass
    
    return policies


def get_pods() -> List[Pod]:
    """Fetch all Pods across namespaces."""
    success, output = run_kubectl(['get', 'pods', '-A', '-o', 'json'])
    if not success:
        return []
    
    pods = []
    try:
        data = json.loads(output)
        for item in data.get('items', []):
            metadata = item.get('metadata', {})
            spec = item.get('spec', {})
            status = item.get('status', {})
            
            pods.append(Pod(
                name=metadata.get('name', ''),
                namespace=metadata.get('namespace', 'default'),
                labels=metadata.get('labels', {}),
                phase=status.get('phase', 'Unknown'),
                node=spec.get('nodeName')
            ))
    except json.JSONDecodeError:
        pass
    
    return pods


def get_pods_covered_by_policy(policy: NetworkPolicy, pods: List[Pod]) -> List[Pod]:
    """Get all pods that are selected by a NetworkPolicy."""
    covered = []
    for pod in pods:
        if pod.namespace == policy.namespace:
            if policy.pod_selector.matches_pod(pod.labels):
                covered.append(pod)
    return covered


def get_policies_covering_pod(pod: Pod, policies: List[NetworkPolicy]) -> List[NetworkPolicy]:
    """Get all NetworkPolicies that cover a specific pod."""
    covering = []
    for policy in policies:
        if policy.namespace == pod.namespace:
            if policy.pod_selector.matches_pod(pod.labels):
                covering.append(policy)
    return covering


def find_exposed_pods(pods: List[Pod], policies: List[NetworkPolicy]) -> Dict[str, List[Pod]]:
    """Find pods not covered by any NetworkPolicy, grouped by namespace."""
    exposed = defaultdict(list)
    
    for pod in pods:
        if not pod.is_running():
            continue
        
        covering = get_policies_covering_pod(pod, policies)
        if not covering:
            exposed[pod.namespace].append(pod)
    
    return dict(exposed)


def find_unused_policies(policies: List[NetworkPolicy], pods: List[Pod]) -> List[NetworkPolicy]:
    """Find NetworkPolicies that don't match any running pods."""
    unused = []
    
    for policy in policies:
        covered = get_pods_covered_by_policy(policy, pods)
        running_covered = [p for p in covered if p.is_running()]
        if not running_covered:
            unused.append(policy)
    
    return unused


def analyze_policy_risks(policy: NetworkPolicy) -> List[SecurityIssue]:
    """Analyze a single NetworkPolicy for security issues."""
    issues = []
    
    # Check for empty podSelector (targets all pods in namespace)
    if policy.targets_all_pods():
        issues.append(SecurityIssue(
            severity='warning',
            category='overly-broad',
            resource_type='NetworkPolicy',
            resource_name=policy.name,
            namespace=policy.namespace,
            description='Policy targets all pods in namespace (empty podSelector)',
            details='Consider using specific labels to target only intended pods'
        ))
    
    # Check ingress rules
    if policy.has_ingress():
        if policy.is_deny_all_ingress():
            issues.append(SecurityIssue(
                severity='info',
                category='deny-all',
                resource_type='NetworkPolicy',
                resource_name=policy.name,
                namespace=policy.namespace,
                description='Denies all ingress traffic (no ingress rules)',
                details='This is intentional pod isolation'
            ))
        else:
            for i, rule in enumerate(policy.ingress_rules):
                if rule.is_allow_all():
                    issues.append(SecurityIssue(
                        severity='critical',
                        category='allow-all',
                        resource_type='NetworkPolicy',
                        resource_name=policy.name,
                        namespace=policy.namespace,
                        description='Allows ingress from anywhere (no from clause)',
                        details=f'Ingress rule {i+1} has no peer restrictions'
                    ))
                else:
                    for peer in rule.peers:
                        if peer.is_allow_all_namespaces():
                            issues.append(SecurityIssue(
                                severity='warning',
                                category='wide-selector',
                                resource_type='NetworkPolicy',
                                resource_name=policy.name,
                                namespace=policy.namespace,
                                description='Allows ingress from all namespaces',
                                details=f'Ingress rule {i+1} has empty namespaceSelector'
                            ))
    
    # Check egress rules
    if policy.has_egress():
        if policy.is_deny_all_egress():
            issues.append(SecurityIssue(
                severity='info',
                category='deny-all',
                resource_type='NetworkPolicy',
                resource_name=policy.name,
                namespace=policy.namespace,
                description='Denies all egress traffic (no egress rules)',
                details='This is intentional pod isolation'
            ))
        else:
            for i, rule in enumerate(policy.egress_rules):
                if rule.is_allow_all():
                    issues.append(SecurityIssue(
                        severity='critical',
                        category='allow-all',
                        resource_type='NetworkPolicy',
                        resource_name=policy.name,
                        namespace=policy.namespace,
                        description='Allows egress to anywhere (no to clause)',
                        details=f'Egress rule {i+1} has no peer restrictions'
                    ))
                else:
                    for peer in rule.peers:
                        if peer.is_allow_all_namespaces():
                            issues.append(SecurityIssue(
                                severity='warning',
                                category='wide-selector',
                                resource_type='NetworkPolicy',
                                resource_name=policy.name,
                                namespace=policy.namespace,
                                description='Allows egress to all namespaces',
                                details=f'Egress rule {i+1} has empty namespaceSelector'
                            ))
    
    # Check for missing egress rules (K8s default is allow all)
    if not policy.has_egress():
        issues.append(SecurityIssue(
            severity='warning',
            category='missing-egress',
            resource_type='NetworkPolicy',
            resource_name=policy.name,
            namespace=policy.namespace,
            description='No egress rules defined (K8s default allows all egress)',
            details='Consider adding explicit egress rules to restrict outbound traffic'
        ))
    
    return issues


def analyze_exposed_pod_risks(exposed_pods: Dict[str, List[Pod]]) -> List[SecurityIssue]:
    """Analyze exposed pods for security issues."""
    issues = []
    
    for namespace, pods in exposed_pods.items():
        is_sensitive = namespace in SENSITIVE_NAMESPACES
        severity = 'critical' if is_sensitive else 'warning'
        
        pod_count = len(pods)
        if pod_count > 0:
            issues.append(SecurityIssue(
                severity=severity,
                category='exposed-pods',
                resource_type='Namespace',
                resource_name=namespace,
                namespace=namespace,
                description=f'{pod_count} pod(s) without NetworkPolicy protection',
                details=f'{"SENSITIVE NAMESPACE - " if is_sensitive else ""}Pods: {", ".join(p.name for p in pods[:5])}{"..." if pod_count > 5 else ""}'
            ))
    
    return issues


def severity_order(severity: str) -> int:
    """Return sort order for severity."""
    return {'critical': 0, 'warning': 1, 'info': 2}.get(severity, 3)


def format_terminal_summary(
    policies: List[NetworkPolicy],
    pods: List[Pod],
    exposed_pods: Dict[str, List[Pod]],
    issues: List[SecurityIssue],
    unused_policies: List[NetworkPolicy]
) -> str:
    """Format summary for terminal output."""
    lines = []
    
    # Header
    lines.append(f"\n{Colors.BOLD}Kubernetes NetworkPolicy Analysis{Colors.RESET}")
    lines.append("=" * 60)
    
    # Overview
    namespaces = set(p.namespace for p in pods)
    ns_with_policies = set(p.namespace for p in policies)
    total_exposed = sum(len(p) for p in exposed_pods.values())
    running_pods = [p for p in pods if p.is_running()]
    covered_count = len(running_pods) - total_exposed
    
    lines.append(f"\n{Colors.BOLD}Overview{Colors.RESET}")
    lines.append("-" * 40)
    lines.append(f"  NetworkPolicies: {len(policies)}")
    lines.append(f"  Namespaces with policies: {len(ns_with_policies)}/{len(namespaces)}")
    lines.append(f"  Pods covered: {covered_count}/{len(running_pods)} ({int(covered_count/max(len(running_pods),1)*100)}%)")
    
    if total_exposed > 0:
        lines.append(f"  {Colors.YELLOW}Pods exposed: {total_exposed} (⚠️  no policy){Colors.RESET}")
    else:
        lines.append(f"  {Colors.GREEN}Pods exposed: 0 ✓{Colors.RESET}")
    
    # Security Issues
    critical = [i for i in issues if i.severity == 'critical']
    warnings = [i for i in issues if i.severity == 'warning']
    info = [i for i in issues if i.severity == 'info']
    
    lines.append(f"\n{Colors.BOLD}Security Issues{Colors.RESET}")
    lines.append("-" * 40)
    
    if critical:
        lines.append(f"  {Colors.RED}🔴 Critical: {len(critical)}{Colors.RESET}")
        # Show critical summaries
        seen = set()
        for issue in critical[:5]:
            key = f"{issue.namespace}/{issue.resource_name}:{issue.description}"
            if key not in seen:
                seen.add(key)
                lines.append(f"    • {issue.description}")
    else:
        lines.append(f"  {Colors.GREEN}🟢 Critical: 0{Colors.RESET}")
    
    if warnings:
        lines.append(f"  {Colors.YELLOW}🟡 Warning: {len(warnings)}{Colors.RESET}")
        # Show warning summaries
        seen = set()
        count = 0
        for issue in warnings:
            if issue.category == 'exposed-pods':
                continue  # Already shown in overview
            key = f"{issue.namespace}/{issue.resource_name}:{issue.description}"
            if key not in seen and count < 3:
                seen.add(key)
                lines.append(f"    • {issue.description}")
                count += 1
    else:
        lines.append(f"  {Colors.GREEN}🟢 Warning: 0{Colors.RESET}")
    
    # Unused policies
    if unused_policies:
        lines.append(f"\n{Colors.CYAN}{Colors.BOLD}👻 Unused Policies{Colors.RESET}")
        lines.append("-" * 40)
        lines.append(f"  {len(unused_policies)} NetworkPolicies with no matching pods")
    
    # Summary line
    lines.append("\n" + "=" * 60)
    if critical:
        status = "NEEDS ATTENTION"
        color = Colors.RED
    elif warnings:
        status = "REVIEW RECOMMENDED"
        color = Colors.YELLOW
    else:
        status = "HEALTHY"
        color = Colors.GREEN
    lines.append(f"Status: {color}{Colors.BOLD}{status}{Colors.RESET}")
    
    return "\n".join(lines)


def format_exposed_output(exposed_pods: Dict[str, List[Pod]]) -> str:
    """Format exposed pods listing."""
    lines = []
    lines.append(f"\n{Colors.BOLD}Exposed Pods (No NetworkPolicy){Colors.RESET}")
    lines.append("=" * 60)
    
    if not exposed_pods:
        lines.append(f"\n{Colors.GREEN}✓ All running pods are covered by NetworkPolicies{Colors.RESET}")
        return "\n".join(lines)
    
    total = sum(len(p) for p in exposed_pods.values())
    lines.append(f"\n{Colors.YELLOW}Found {total} pods without NetworkPolicy protection{Colors.RESET}")
    
    # Sort namespaces: sensitive first
    sorted_ns = sorted(exposed_pods.keys(), key=lambda ns: (ns not in SENSITIVE_NAMESPACES, ns))
    
    for namespace in sorted_ns:
        pods = exposed_pods[namespace]
        is_sensitive = namespace in SENSITIVE_NAMESPACES
        
        if is_sensitive:
            lines.append(f"\n{Colors.RED}📁 {namespace} [SENSITIVE]{Colors.RESET}")
        else:
            lines.append(f"\n{Colors.CYAN}📁 {namespace}{Colors.RESET}")
        
        for pod in sorted(pods, key=lambda p: p.name)[:20]:
            labels_str = ', '.join(f"{k}={v}" for k, v in list(pod.labels.items())[:3])
            if len(pod.labels) > 3:
                labels_str += ", ..."
            lines.append(f"  • {pod.name}")
            if labels_str:
                lines.append(f"    {Colors.DIM}Labels: {labels_str}{Colors.RESET}")
        
        if len(pods) > 20:
            lines.append(f"  ... and {len(pods) - 20} more")
    
    return "\n".join(lines)


def format_policies_output(policies: List[NetworkPolicy]) -> str:
    """Format policies listing."""
    lines = []
    lines.append(f"\n{Colors.BOLD}NetworkPolicies{Colors.RESET}")
    lines.append("=" * 60)
    
    if not policies:
        lines.append(f"\n{Colors.YELLOW}No NetworkPolicies found in the cluster{Colors.RESET}")
        return "\n".join(lines)
    
    # Group by namespace
    by_ns = defaultdict(list)
    for policy in policies:
        by_ns[policy.namespace].append(policy)
    
    for namespace in sorted(by_ns.keys()):
        ns_policies = by_ns[namespace]
        lines.append(f"\n{Colors.CYAN}📁 {namespace} ({len(ns_policies)} policies){Colors.RESET}")
        lines.append("-" * 40)
        
        for policy in sorted(ns_policies, key=lambda p: p.name):
            # Determine policy characteristics
            types = policy.policy_types
            types_str = "+".join(types)
            
            ingress_count = len(policy.ingress_rules)
            egress_count = len(policy.egress_rules)
            
            # Check for issues
            issues = analyze_policy_risks(policy)
            has_critical = any(i.severity == 'critical' for i in issues)
            has_warning = any(i.severity == 'warning' for i in issues)
            
            if has_critical:
                icon = f"{Colors.RED}✗{Colors.RESET}"
            elif has_warning:
                icon = f"{Colors.YELLOW}!{Colors.RESET}"
            else:
                icon = f"{Colors.GREEN}✓{Colors.RESET}"
            
            lines.append(f"  {icon} {policy.name}")
            lines.append(f"    Types: {types_str} | Ingress rules: {ingress_count} | Egress rules: {egress_count}")
            lines.append(f"    Selector: {policy.pod_selector.summary()}")
            
            # Show critical issues inline
            for issue in issues:
                if issue.severity == 'critical':
                    lines.append(f"    {Colors.RED}⚠ {issue.description}{Colors.RESET}")
    
    return "\n".join(lines)


def format_risks_output(issues: List[SecurityIssue]) -> str:
    """Format detailed risk analysis."""
    lines = []
    lines.append(f"\n{Colors.BOLD}Security Risk Analysis{Colors.RESET}")
    lines.append("=" * 60)
    
    # Filter out info-level issues for the main display
    actionable = [i for i in issues if i.severity in ('critical', 'warning')]
    
    if not actionable:
        lines.append(f"\n{Colors.GREEN}✓ No security risks detected{Colors.RESET}")
        return "\n".join(lines)
    
    # Group by severity
    critical = [i for i in issues if i.severity == 'critical']
    warnings = [i for i in issues if i.severity == 'warning']
    
    if critical:
        lines.append(f"\n{Colors.RED}{Colors.BOLD}🔴 Critical ({len(critical)}){Colors.RESET}")
        lines.append("-" * 40)
        
        seen = {}
        for issue in critical:
            key = f"{issue.namespace}/{issue.resource_name}:{issue.description}"
            if key not in seen:
                seen[key] = issue
        
        for issue in list(seen.values())[:15]:
            lines.append(f"  {Colors.RED}✗{Colors.RESET} {issue.resource_type}: {issue.namespace}/{issue.resource_name}")
            lines.append(f"    {issue.description}")
            if issue.details:
                lines.append(f"    {Colors.DIM}{issue.details}{Colors.RESET}")
    
    if warnings:
        lines.append(f"\n{Colors.YELLOW}{Colors.BOLD}🟡 Warnings ({len(warnings)}){Colors.RESET}")
        lines.append("-" * 40)
        
        # Group warnings by category
        by_category = defaultdict(list)
        for issue in warnings:
            by_category[issue.category].append(issue)
        
        for category, cat_issues in sorted(by_category.items()):
            lines.append(f"\n  {Colors.BOLD}{category.replace('-', ' ').title()}{Colors.RESET}")
            
            seen = set()
            for issue in cat_issues[:10]:
                key = f"{issue.namespace}/{issue.resource_name}:{issue.description}"
                if key not in seen:
                    seen.add(key)
                    lines.append(f"    {Colors.YELLOW}!{Colors.RESET} {issue.namespace}/{issue.resource_name}")
                    lines.append(f"      {issue.description}")
    
    # Summary
    lines.append("\n" + "-" * 40)
    lines.append(f"Total: {len(critical)} critical, {len(warnings)} warnings")
    
    return "\n".join(lines)


def format_detail_output(policy: NetworkPolicy, pods: List[Pod]) -> str:
    """Format detailed view of a single policy."""
    lines = []
    lines.append(f"\n{Colors.BOLD}NetworkPolicy: {policy.namespace}/{policy.name}{Colors.RESET}")
    lines.append("=" * 60)
    
    # Basic info
    lines.append(f"\n{Colors.CYAN}General{Colors.RESET}")
    lines.append("-" * 40)
    lines.append(f"  Namespace: {policy.namespace}")
    lines.append(f"  Policy Types: {', '.join(policy.policy_types)}")
    lines.append(f"  Pod Selector: {policy.pod_selector.summary()}")
    
    # Matching pods
    covered = get_pods_covered_by_policy(policy, pods)
    running_covered = [p for p in covered if p.is_running()]
    
    lines.append(f"\n{Colors.CYAN}Matching Pods ({len(running_covered)} running){Colors.RESET}")
    lines.append("-" * 40)
    if running_covered:
        for pod in sorted(running_covered, key=lambda p: p.name)[:15]:
            lines.append(f"  • {pod.name}")
        if len(running_covered) > 15:
            lines.append(f"  ... and {len(running_covered) - 15} more")
    else:
        lines.append(f"  {Colors.YELLOW}No running pods match this policy{Colors.RESET}")
    
    # Ingress rules
    if policy.has_ingress():
        lines.append(f"\n{Colors.CYAN}Ingress Rules{Colors.RESET}")
        lines.append("-" * 40)
        
        if policy.is_deny_all_ingress():
            lines.append(f"  {Colors.RED}DENY ALL{Colors.RESET} - No ingress rules defined")
        else:
            for i, rule in enumerate(policy.ingress_rules):
                lines.append(f"\n  Rule {i+1}:")
                
                if not rule.peers:
                    lines.append(f"    {Colors.RED}From: <anywhere>{Colors.RESET}")
                else:
                    for peer in rule.peers:
                        lines.append(f"    From: {peer.summary()}")
                
                if not rule.ports:
                    lines.append(f"    Ports: <all>")
                else:
                    ports_str = ', '.join(p.summary() for p in rule.ports)
                    lines.append(f"    Ports: {ports_str}")
    
    # Egress rules
    if policy.has_egress():
        lines.append(f"\n{Colors.CYAN}Egress Rules{Colors.RESET}")
        lines.append("-" * 40)
        
        if policy.is_deny_all_egress():
            lines.append(f"  {Colors.RED}DENY ALL{Colors.RESET} - No egress rules defined")
        else:
            for i, rule in enumerate(policy.egress_rules):
                lines.append(f"\n  Rule {i+1}:")
                
                if not rule.peers:
                    lines.append(f"    {Colors.RED}To: <anywhere>{Colors.RESET}")
                else:
                    for peer in rule.peers:
                        lines.append(f"    To: {peer.summary()}")
                
                if not rule.ports:
                    lines.append(f"    Ports: <all>")
                else:
                    ports_str = ', '.join(p.summary() for p in rule.ports)
                    lines.append(f"    Ports: {ports_str}")
    elif "Egress" not in policy.policy_types:
        lines.append(f"\n{Colors.CYAN}Egress Rules{Colors.RESET}")
        lines.append("-" * 40)
        lines.append(f"  {Colors.YELLOW}Not defined (default: allow all egress){Colors.RESET}")
    
    # Security analysis
    issues = analyze_policy_risks(policy)
    if issues:
        lines.append(f"\n{Colors.CYAN}Security Analysis{Colors.RESET}")
        lines.append("-" * 40)
        for issue in issues:
            if issue.severity == 'critical':
                lines.append(f"  {Colors.RED}🔴 {issue.description}{Colors.RESET}")
            elif issue.severity == 'warning':
                lines.append(f"  {Colors.YELLOW}🟡 {issue.description}{Colors.RESET}")
            else:
                lines.append(f"  {Colors.BLUE}ℹ️  {issue.description}{Colors.RESET}")
    
    return "\n".join(lines)


def format_unused_output(unused_policies: List[NetworkPolicy]) -> str:
    """Format unused policies output."""
    lines = []
    lines.append(f"\n{Colors.BOLD}Unused NetworkPolicies{Colors.RESET}")
    lines.append("=" * 60)
    
    if not unused_policies:
        lines.append(f"\n{Colors.GREEN}✓ All NetworkPolicies have matching pods{Colors.RESET}")
        return "\n".join(lines)
    
    lines.append(f"\n{Colors.YELLOW}Found {len(unused_policies)} policies with no matching running pods{Colors.RESET}")
    
    # Group by namespace
    by_ns = defaultdict(list)
    for policy in unused_policies:
        by_ns[policy.namespace].append(policy)
    
    for namespace in sorted(by_ns.keys()):
        lines.append(f"\n{Colors.CYAN}📁 {namespace}{Colors.RESET}")
        
        for policy in sorted(by_ns[namespace], key=lambda p: p.name):
            lines.append(f"  • {policy.name}")
            lines.append(f"    Selector: {policy.pod_selector.summary()}")
    
    lines.append(f"\n{Colors.DIM}Note: These policies may be waiting for pods to be deployed{Colors.RESET}")
    
    return "\n".join(lines)


def to_json(
    policies: List[NetworkPolicy],
    pods: List[Pod],
    exposed_pods: Dict[str, List[Pod]],
    issues: List[SecurityIssue],
    unused_policies: List[NetworkPolicy]
) -> str:
    """Convert analysis to JSON."""
    running_pods = [p for p in pods if p.is_running()]
    total_exposed = sum(len(p) for p in exposed_pods.values())
    namespaces = set(p.namespace for p in pods)
    ns_with_policies = set(p.namespace for p in policies)
    
    data = {
        'timestamp': datetime.now().isoformat(),
        'summary': {
            'network_policies': len(policies),
            'namespaces_total': len(namespaces),
            'namespaces_with_policies': len(ns_with_policies),
            'pods_total': len(running_pods),
            'pods_covered': len(running_pods) - total_exposed,
            'pods_exposed': total_exposed,
            'coverage_percent': int((len(running_pods) - total_exposed) / max(len(running_pods), 1) * 100),
            'critical_issues': len([i for i in issues if i.severity == 'critical']),
            'warnings': len([i for i in issues if i.severity == 'warning']),
            'unused_policies': len(unused_policies)
        },
        'exposed_pods': {
            ns: [{'name': p.name, 'labels': p.labels} for p in pods_list]
            for ns, pods_list in exposed_pods.items()
        },
        'issues': [
            {
                'severity': i.severity,
                'category': i.category,
                'resource_type': i.resource_type,
                'resource_name': i.resource_name,
                'namespace': i.namespace,
                'description': i.description,
                'details': i.details
            }
            for i in sorted(issues, key=lambda x: severity_order(x.severity))
        ],
        'unused_policies': [
            {
                'name': p.name,
                'namespace': p.namespace,
                'pod_selector': p.pod_selector.summary()
            }
            for p in unused_policies
        ],
        'policies': [
            {
                'name': p.name,
                'namespace': p.namespace,
                'policy_types': p.policy_types,
                'pod_selector': p.pod_selector.summary(),
                'ingress_rules_count': len(p.ingress_rules),
                'egress_rules_count': len(p.egress_rules)
            }
            for p in policies
        ]
    }
    return json.dumps(data, indent=2)


def to_markdown(
    policies: List[NetworkPolicy],
    pods: List[Pod],
    exposed_pods: Dict[str, List[Pod]],
    issues: List[SecurityIssue],
    unused_policies: List[NetworkPolicy]
) -> str:
    """Convert analysis to Markdown."""
    lines = []
    lines.append("# Kubernetes NetworkPolicy Analysis Report")
    lines.append(f"\n*Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}*\n")
    
    # Summary
    running_pods = [p for p in pods if p.is_running()]
    total_exposed = sum(len(p) for p in exposed_pods.values())
    namespaces = set(p.namespace for p in pods)
    ns_with_policies = set(p.namespace for p in policies)
    coverage = int((len(running_pods) - total_exposed) / max(len(running_pods), 1) * 100)
    
    lines.append("## Summary\n")
    lines.append("| Metric | Value |")
    lines.append("|--------|-------|")
    lines.append(f"| NetworkPolicies | {len(policies)} |")
    lines.append(f"| Namespaces with policies | {len(ns_with_policies)}/{len(namespaces)} |")
    lines.append(f"| Pods covered | {len(running_pods) - total_exposed}/{len(running_pods)} ({coverage}%) |")
    lines.append(f"| Pods exposed | {total_exposed} |")
    lines.append(f"| Critical Issues | {len([i for i in issues if i.severity == 'critical'])} |")
    lines.append(f"| Warnings | {len([i for i in issues if i.severity == 'warning'])} |")
    lines.append(f"| Unused Policies | {len(unused_policies)} |")
    
    # Issues
    critical = [i for i in issues if i.severity == 'critical']
    warnings = [i for i in issues if i.severity == 'warning']
    
    if critical:
        lines.append("\n## 🔴 Critical Issues\n")
        seen = set()
        for issue in critical:
            key = f"{issue.namespace}/{issue.resource_name}:{issue.description}"
            if key not in seen:
                seen.add(key)
                lines.append(f"- **{issue.resource_type}:** `{issue.namespace}/{issue.resource_name}`")
                lines.append(f"  - {issue.description}")
    
    if warnings:
        lines.append("\n## 🟡 Warnings\n")
        seen = set()
        for issue in warnings[:30]:
            key = f"{issue.namespace}/{issue.resource_name}:{issue.description}"
            if key not in seen:
                seen.add(key)
                lines.append(f"- **{issue.resource_type}:** `{issue.namespace}/{issue.resource_name}`")
                lines.append(f"  - {issue.description}")
    
    # Exposed pods
    if exposed_pods:
        lines.append("\n## 🚨 Exposed Pods\n")
        lines.append("Pods without NetworkPolicy protection:\n")
        for ns in sorted(exposed_pods.keys()):
            is_sensitive = ns in SENSITIVE_NAMESPACES
            marker = " ⚠️ SENSITIVE" if is_sensitive else ""
            lines.append(f"\n### {ns}{marker}\n")
            for pod in exposed_pods[ns][:10]:
                lines.append(f"- `{pod.name}`")
            if len(exposed_pods[ns]) > 10:
                lines.append(f"- *...and {len(exposed_pods[ns]) - 10} more*")
    
    # Unused
    if unused_policies:
        lines.append("\n## 👻 Unused Policies\n")
        for policy in unused_policies[:20]:
            lines.append(f"- `{policy.namespace}/{policy.name}` - Selector: {policy.pod_selector.summary()}")
    
    return "\n".join(lines)


def find_policy(policies: List[NetworkPolicy], name: str) -> Optional[NetworkPolicy]:
    """Find a policy by name (optionally namespace/name format)."""
    if '/' in name:
        namespace, policy_name = name.split('/', 1)
        for policy in policies:
            if policy.namespace == namespace and policy.name == policy_name:
                return policy
    else:
        # Search by name only, return first match
        for policy in policies:
            if policy.name == name:
                return policy
    return None


def main():
    parser = argparse.ArgumentParser(
        description='Kubernetes NetworkPolicy Analyzer - Audit network policies for security gaps',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  k8s-netpol-analyzer                    # Summary with security issues
  k8s-netpol-analyzer exposed            # Find pods without NetworkPolicy
  k8s-netpol-analyzer policies           # List all NetworkPolicies
  k8s-netpol-analyzer risks              # Detailed security analysis
  k8s-netpol-analyzer detail my-policy   # Deep dive into specific policy
  k8s-netpol-analyzer unused             # Find orphaned policies
  k8s-netpol-analyzer --json             # JSON output for scripting
        """
    )
    
    parser.add_argument('command', nargs='?', default='summary',
                        choices=['summary', 'exposed', 'policies', 'risks', 'detail', 'unused'],
                        help='Command to run (default: summary)')
    parser.add_argument('policy_name', nargs='?', default=None,
                        help='Policy name for detail command (format: namespace/name or just name)')
    parser.add_argument('--json', action='store_true', help='Output as JSON')
    parser.add_argument('--markdown', action='store_true', help='Output as Markdown')
    parser.add_argument('--output', '-o', help='Write output to file')
    
    args = parser.parse_args()
    
    # Validate detail command has policy name
    if args.command == 'detail' and not args.policy_name:
        print(f"{Colors.RED}Error: detail command requires a policy name{Colors.RESET}", file=sys.stderr)
        print("Usage: k8s-netpol-analyzer detail <namespace/name>", file=sys.stderr)
        sys.exit(3)
    
    # Check kubectl
    success, _ = run_kubectl(['version', '--client'])
    if not success:
        print(f"{Colors.RED}Error: kubectl not available{Colors.RESET}", file=sys.stderr)
        sys.exit(3)
    
    # Fetch data in parallel
    print(f"{Colors.DIM}Fetching NetworkPolicy data...{Colors.RESET}", file=sys.stderr)
    
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = {
            executor.submit(get_network_policies): 'policies',
            executor.submit(get_pods): 'pods'
        }
        
        results = {}
        for future in as_completed(futures):
            key = futures[future]
            results[key] = future.result()
    
    policies = results['policies']
    pods = results['pods']
    
    # Analyze
    exposed_pods = find_exposed_pods(pods, policies)
    unused_policies = find_unused_policies(policies, pods)
    
    # Gather all issues
    all_issues = []
    for policy in policies:
        all_issues.extend(analyze_policy_risks(policy))
    all_issues.extend(analyze_exposed_pod_risks(exposed_pods))
    
    # Handle detail command specially
    if args.command == 'detail':
        policy = find_policy(policies, args.policy_name)
        if not policy:
            print(f"{Colors.RED}Error: Policy '{args.policy_name}' not found{Colors.RESET}", file=sys.stderr)
            print(f"Use 'k8s-netpol-analyzer policies' to see available policies", file=sys.stderr)
            sys.exit(3)
        output = format_detail_output(policy, pods)
        print(output)
        sys.exit(0)
    
    # Generate output
    if args.json:
        output = to_json(policies, pods, exposed_pods, all_issues, unused_policies)
    elif args.markdown:
        output = to_markdown(policies, pods, exposed_pods, all_issues, unused_policies)
    else:
        if args.command == 'summary':
            output = format_terminal_summary(policies, pods, exposed_pods, all_issues, unused_policies)
        elif args.command == 'exposed':
            output = format_exposed_output(exposed_pods)
        elif args.command == 'policies':
            output = format_policies_output(policies)
        elif args.command == 'risks':
            output = format_risks_output(all_issues)
        elif args.command == 'unused':
            output = format_unused_output(unused_policies)
        else:
            output = format_terminal_summary(policies, pods, exposed_pods, all_issues, unused_policies)
    
    # Output
    if args.output:
        with open(args.output, 'w') as f:
            f.write(output)
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(output)
    
    # Exit code
    critical_count = len([i for i in all_issues if i.severity == 'critical'])
    warning_count = len([i for i in all_issues if i.severity == 'warning'])
    
    if critical_count > 0:
        sys.exit(2)
    elif warning_count > 0:
        sys.exit(1)
    else:
        sys.exit(0)


if __name__ == '__main__':
    main()
