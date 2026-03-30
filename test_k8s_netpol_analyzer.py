#!/usr/bin/env python3
"""Tests for k8s-netpol-analyzer."""

import json
import unittest
from k8s_netpol_analyzer import (
    PodSelector, NetworkPolicyPeer, NetworkPolicyPort, NetworkPolicyRule,
    NetworkPolicy, Pod, SecurityIssue,
    analyze_policy_risks, analyze_exposed_pod_risks,
    get_pods_covered_by_policy, get_policies_covering_pod,
    find_exposed_pods, find_unused_policies,
    parse_pod_selector, parse_peer, parse_rule,
    SENSITIVE_NAMESPACES
)


class TestPodSelector(unittest.TestCase):
    """Test PodSelector functionality."""
    
    def test_empty_selector_matches_all(self):
        """Empty selector should match all pods."""
        selector = PodSelector()
        self.assertTrue(selector.is_empty())
        self.assertTrue(selector.matches_pod({'app': 'nginx', 'env': 'prod'}))
        self.assertTrue(selector.matches_pod({}))
    
    def test_match_labels(self):
        """Test label matching."""
        selector = PodSelector(match_labels={'app': 'nginx'})
        self.assertFalse(selector.is_empty())
        self.assertTrue(selector.matches_pod({'app': 'nginx', 'version': 'v1'}))
        self.assertFalse(selector.matches_pod({'app': 'apache'}))
        self.assertFalse(selector.matches_pod({}))
    
    def test_match_labels_multiple(self):
        """Test multiple label matching (AND logic)."""
        selector = PodSelector(match_labels={'app': 'nginx', 'env': 'prod'})
        self.assertTrue(selector.matches_pod({'app': 'nginx', 'env': 'prod', 'version': 'v1'}))
        self.assertFalse(selector.matches_pod({'app': 'nginx', 'env': 'dev'}))
        self.assertFalse(selector.matches_pod({'app': 'nginx'}))
    
    def test_match_expressions_in(self):
        """Test In operator in match expressions."""
        selector = PodSelector(match_expressions=[
            {'key': 'env', 'operator': 'In', 'values': ['prod', 'staging']}
        ])
        self.assertTrue(selector.matches_pod({'env': 'prod'}))
        self.assertTrue(selector.matches_pod({'env': 'staging'}))
        self.assertFalse(selector.matches_pod({'env': 'dev'}))
        self.assertFalse(selector.matches_pod({}))
    
    def test_match_expressions_not_in(self):
        """Test NotIn operator in match expressions."""
        selector = PodSelector(match_expressions=[
            {'key': 'env', 'operator': 'NotIn', 'values': ['dev', 'test']}
        ])
        self.assertTrue(selector.matches_pod({'env': 'prod'}))
        self.assertTrue(selector.matches_pod({}))  # Key doesn't exist
        self.assertFalse(selector.matches_pod({'env': 'dev'}))
    
    def test_match_expressions_exists(self):
        """Test Exists operator in match expressions."""
        selector = PodSelector(match_expressions=[
            {'key': 'monitored', 'operator': 'Exists', 'values': []}
        ])
        self.assertTrue(selector.matches_pod({'monitored': 'true'}))
        self.assertTrue(selector.matches_pod({'monitored': ''}))
        self.assertFalse(selector.matches_pod({'app': 'nginx'}))
    
    def test_match_expressions_does_not_exist(self):
        """Test DoesNotExist operator in match expressions."""
        selector = PodSelector(match_expressions=[
            {'key': 'legacy', 'operator': 'DoesNotExist', 'values': []}
        ])
        self.assertTrue(selector.matches_pod({'app': 'nginx'}))
        self.assertTrue(selector.matches_pod({}))
        self.assertFalse(selector.matches_pod({'legacy': 'true'}))
    
    def test_summary(self):
        """Test human-readable summary."""
        selector = PodSelector(match_labels={'app': 'nginx'})
        self.assertIn('app=nginx', selector.summary())
        
        empty = PodSelector()
        self.assertEqual('<all pods>', empty.summary())


class TestNetworkPolicyPeer(unittest.TestCase):
    """Test NetworkPolicyPeer functionality."""
    
    def test_allow_all_no_selectors(self):
        """Peer with no selectors allows all."""
        peer = NetworkPolicyPeer()
        self.assertTrue(peer.is_allow_all())
    
    def test_ip_block_not_allow_all(self):
        """Peer with IP block is not allow-all."""
        peer = NetworkPolicyPeer(ip_block={'cidr': '10.0.0.0/8'})
        self.assertFalse(peer.is_allow_all())
    
    def test_allow_all_namespaces(self):
        """Empty namespace selector allows all namespaces."""
        peer = NetworkPolicyPeer(namespace_selector=PodSelector())
        self.assertTrue(peer.is_allow_all_namespaces())
    
    def test_specific_namespace_selector(self):
        """Specific namespace selector does not allow all."""
        peer = NetworkPolicyPeer(
            namespace_selector=PodSelector(match_labels={'name': 'production'})
        )
        self.assertFalse(peer.is_allow_all_namespaces())


class TestNetworkPolicyRule(unittest.TestCase):
    """Test NetworkPolicyRule functionality."""
    
    def test_empty_peers_is_allow_all(self):
        """Rule with no peers allows all traffic."""
        rule = NetworkPolicyRule()
        self.assertTrue(rule.is_allow_all())
    
    def test_peers_not_allow_all(self):
        """Rule with specific peers is not allow-all."""
        rule = NetworkPolicyRule(peers=[
            NetworkPolicyPeer(pod_selector=PodSelector(match_labels={'app': 'db'}))
        ])
        self.assertFalse(rule.is_allow_all())


class TestNetworkPolicy(unittest.TestCase):
    """Test NetworkPolicy functionality."""
    
    def test_deny_all_ingress(self):
        """Policy with Ingress type but no rules denies all ingress."""
        policy = NetworkPolicy(
            name='deny-all',
            namespace='default',
            pod_selector=PodSelector(match_labels={'app': 'web'}),
            ingress_rules=[],
            egress_rules=[],
            policy_types=['Ingress']
        )
        self.assertTrue(policy.is_deny_all_ingress())
        self.assertFalse(policy.is_deny_all_egress())  # Egress not in policy_types
    
    def test_deny_all_egress(self):
        """Policy with Egress type but no rules denies all egress."""
        policy = NetworkPolicy(
            name='deny-all-egress',
            namespace='default',
            pod_selector=PodSelector(),
            ingress_rules=[],
            egress_rules=[],
            policy_types=['Egress']
        )
        self.assertTrue(policy.is_deny_all_egress())
    
    def test_targets_all_pods(self):
        """Empty pod selector targets all pods."""
        policy = NetworkPolicy(
            name='cluster-wide',
            namespace='default',
            pod_selector=PodSelector(),
            ingress_rules=[],
            egress_rules=[],
            policy_types=['Ingress']
        )
        self.assertTrue(policy.targets_all_pods())
    
    def test_targets_specific_pods(self):
        """Non-empty pod selector targets specific pods."""
        policy = NetworkPolicy(
            name='specific',
            namespace='default',
            pod_selector=PodSelector(match_labels={'app': 'web'}),
            ingress_rules=[],
            egress_rules=[],
            policy_types=['Ingress']
        )
        self.assertFalse(policy.targets_all_pods())


class TestPolicyRiskAnalysis(unittest.TestCase):
    """Test policy risk analysis."""
    
    def test_allow_all_ingress_critical(self):
        """Allow-all ingress rule is critical."""
        policy = NetworkPolicy(
            name='allow-all-ingress',
            namespace='default',
            pod_selector=PodSelector(match_labels={'app': 'web'}),
            ingress_rules=[NetworkPolicyRule()],  # No peers = allow all
            egress_rules=[],
            policy_types=['Ingress']
        )
        issues = analyze_policy_risks(policy)
        critical = [i for i in issues if i.severity == 'critical']
        self.assertTrue(any('ingress from anywhere' in i.description.lower() for i in critical))
    
    def test_allow_all_egress_critical(self):
        """Allow-all egress rule is critical."""
        policy = NetworkPolicy(
            name='allow-all-egress',
            namespace='default',
            pod_selector=PodSelector(match_labels={'app': 'web'}),
            ingress_rules=[],
            egress_rules=[NetworkPolicyRule()],  # No peers = allow all
            policy_types=['Ingress', 'Egress']
        )
        issues = analyze_policy_risks(policy)
        critical = [i for i in issues if i.severity == 'critical']
        self.assertTrue(any('egress to anywhere' in i.description.lower() for i in critical))
    
    def test_missing_egress_warning(self):
        """Policy without egress rules generates warning."""
        policy = NetworkPolicy(
            name='ingress-only',
            namespace='default',
            pod_selector=PodSelector(match_labels={'app': 'web'}),
            ingress_rules=[NetworkPolicyRule(peers=[
                NetworkPolicyPeer(pod_selector=PodSelector(match_labels={'app': 'api'}))
            ])],
            egress_rules=[],
            policy_types=['Ingress']  # No Egress in policy types
        )
        issues = analyze_policy_risks(policy)
        warnings = [i for i in issues if i.severity == 'warning']
        self.assertTrue(any('egress' in i.description.lower() for i in warnings))
    
    def test_empty_pod_selector_warning(self):
        """Empty pod selector generates warning."""
        policy = NetworkPolicy(
            name='all-pods',
            namespace='default',
            pod_selector=PodSelector(),  # Targets all pods
            ingress_rules=[],
            egress_rules=[],
            policy_types=['Ingress']
        )
        issues = analyze_policy_risks(policy)
        warnings = [i for i in issues if i.severity == 'warning']
        self.assertTrue(any('all pods' in i.description.lower() for i in warnings))
    
    def test_wide_namespace_selector_warning(self):
        """Empty namespace selector generates warning."""
        policy = NetworkPolicy(
            name='wide-ingress',
            namespace='default',
            pod_selector=PodSelector(match_labels={'app': 'web'}),
            ingress_rules=[NetworkPolicyRule(peers=[
                NetworkPolicyPeer(namespace_selector=PodSelector())  # All namespaces
            ])],
            egress_rules=[],
            policy_types=['Ingress']
        )
        issues = analyze_policy_risks(policy)
        warnings = [i for i in issues if i.severity == 'warning']
        self.assertTrue(any('all namespaces' in i.description.lower() for i in warnings))
    
    def test_deny_all_ingress_info(self):
        """Deny-all ingress is info (intentional isolation)."""
        policy = NetworkPolicy(
            name='isolated',
            namespace='default',
            pod_selector=PodSelector(match_labels={'app': 'db'}),
            ingress_rules=[],  # Empty = deny all
            egress_rules=[],
            policy_types=['Ingress']
        )
        issues = analyze_policy_risks(policy)
        info = [i for i in issues if i.severity == 'info']
        self.assertTrue(any('denies all ingress' in i.description.lower() for i in info))


class TestExposedPodAnalysis(unittest.TestCase):
    """Test exposed pod detection."""
    
    def test_exposed_pods_in_sensitive_namespace_critical(self):
        """Exposed pods in sensitive namespace are critical."""
        exposed = {'kube-system': [
            Pod(name='coredns-1', namespace='kube-system', labels={}, phase='Running')
        ]}
        issues = analyze_exposed_pod_risks(exposed)
        critical = [i for i in issues if i.severity == 'critical']
        self.assertEqual(len(critical), 1)
        self.assertIn('kube-system', critical[0].namespace)
    
    def test_exposed_pods_in_normal_namespace_warning(self):
        """Exposed pods in normal namespace are warning."""
        exposed = {'my-app': [
            Pod(name='web-1', namespace='my-app', labels={'app': 'web'}, phase='Running')
        ]}
        issues = analyze_exposed_pod_risks(exposed)
        warnings = [i for i in issues if i.severity == 'warning']
        self.assertEqual(len(warnings), 1)


class TestPodCoverage(unittest.TestCase):
    """Test pod coverage detection."""
    
    def test_get_pods_covered_by_policy(self):
        """Test finding pods covered by a policy."""
        policy = NetworkPolicy(
            name='web-policy',
            namespace='default',
            pod_selector=PodSelector(match_labels={'app': 'web'}),
            ingress_rules=[],
            egress_rules=[],
            policy_types=['Ingress']
        )
        pods = [
            Pod(name='web-1', namespace='default', labels={'app': 'web'}, phase='Running'),
            Pod(name='web-2', namespace='default', labels={'app': 'web', 'version': 'v2'}, phase='Running'),
            Pod(name='api-1', namespace='default', labels={'app': 'api'}, phase='Running'),
            Pod(name='web-3', namespace='other', labels={'app': 'web'}, phase='Running'),  # Different namespace
        ]
        
        covered = get_pods_covered_by_policy(policy, pods)
        self.assertEqual(len(covered), 2)
        self.assertTrue(all(p.name.startswith('web') and p.namespace == 'default' for p in covered))
    
    def test_get_policies_covering_pod(self):
        """Test finding policies that cover a pod."""
        pod = Pod(name='web-1', namespace='default', labels={'app': 'web', 'env': 'prod'}, phase='Running')
        
        policies = [
            NetworkPolicy(
                name='web-policy',
                namespace='default',
                pod_selector=PodSelector(match_labels={'app': 'web'}),
                ingress_rules=[],
                egress_rules=[],
                policy_types=['Ingress']
            ),
            NetworkPolicy(
                name='prod-policy',
                namespace='default',
                pod_selector=PodSelector(match_labels={'env': 'prod'}),
                ingress_rules=[],
                egress_rules=[],
                policy_types=['Ingress']
            ),
            NetworkPolicy(
                name='api-policy',
                namespace='default',
                pod_selector=PodSelector(match_labels={'app': 'api'}),
                ingress_rules=[],
                egress_rules=[],
                policy_types=['Ingress']
            ),
        ]
        
        covering = get_policies_covering_pod(pod, policies)
        self.assertEqual(len(covering), 2)
        self.assertTrue(any(p.name == 'web-policy' for p in covering))
        self.assertTrue(any(p.name == 'prod-policy' for p in covering))
    
    def test_find_exposed_pods(self):
        """Test finding pods without any policy coverage."""
        policies = [
            NetworkPolicy(
                name='web-policy',
                namespace='default',
                pod_selector=PodSelector(match_labels={'app': 'web'}),
                ingress_rules=[],
                egress_rules=[],
                policy_types=['Ingress']
            ),
        ]
        pods = [
            Pod(name='web-1', namespace='default', labels={'app': 'web'}, phase='Running'),
            Pod(name='api-1', namespace='default', labels={'app': 'api'}, phase='Running'),
            Pod(name='db-1', namespace='default', labels={'app': 'db'}, phase='Running'),
        ]
        
        exposed = find_exposed_pods(pods, policies)
        self.assertEqual(len(exposed.get('default', [])), 2)
        exposed_names = [p.name for p in exposed.get('default', [])]
        self.assertIn('api-1', exposed_names)
        self.assertIn('db-1', exposed_names)
        self.assertNotIn('web-1', exposed_names)


class TestUnusedPolicies(unittest.TestCase):
    """Test unused policy detection."""
    
    def test_find_unused_policies(self):
        """Detect policies with no matching pods."""
        policies = [
            NetworkPolicy(
                name='active-policy',
                namespace='default',
                pod_selector=PodSelector(match_labels={'app': 'web'}),
                ingress_rules=[],
                egress_rules=[],
                policy_types=['Ingress']
            ),
            NetworkPolicy(
                name='orphan-policy',
                namespace='default',
                pod_selector=PodSelector(match_labels={'app': 'deleted'}),
                ingress_rules=[],
                egress_rules=[],
                policy_types=['Ingress']
            ),
        ]
        pods = [
            Pod(name='web-1', namespace='default', labels={'app': 'web'}, phase='Running'),
        ]
        
        unused = find_unused_policies(policies, pods)
        self.assertEqual(len(unused), 1)
        self.assertEqual(unused[0].name, 'orphan-policy')
    
    def test_policy_with_pending_pods_not_unused(self):
        """Policy matching pending pods is still unused (only counts running)."""
        policies = [
            NetworkPolicy(
                name='pending-policy',
                namespace='default',
                pod_selector=PodSelector(match_labels={'app': 'starting'}),
                ingress_rules=[],
                egress_rules=[],
                policy_types=['Ingress']
            ),
        ]
        pods = [
            Pod(name='starting-1', namespace='default', labels={'app': 'starting'}, phase='Pending'),
        ]
        
        unused = find_unused_policies(policies, pods)
        self.assertEqual(len(unused), 1)  # Still unused because pod isn't running


class TestParsers(unittest.TestCase):
    """Test JSON parsing functions."""
    
    def test_parse_pod_selector_empty(self):
        """Parse empty pod selector."""
        selector = parse_pod_selector({})
        self.assertTrue(selector.is_empty())
    
    def test_parse_pod_selector_labels(self):
        """Parse pod selector with labels."""
        selector = parse_pod_selector({
            'matchLabels': {'app': 'nginx', 'env': 'prod'}
        })
        self.assertEqual(selector.match_labels, {'app': 'nginx', 'env': 'prod'})
    
    def test_parse_peer_with_pod_selector(self):
        """Parse peer with pod selector."""
        peer = parse_peer({
            'podSelector': {'matchLabels': {'app': 'db'}}
        })
        self.assertIsNotNone(peer.pod_selector)
        self.assertEqual(peer.pod_selector.match_labels, {'app': 'db'})
    
    def test_parse_peer_with_ip_block(self):
        """Parse peer with IP block."""
        peer = parse_peer({
            'ipBlock': {
                'cidr': '10.0.0.0/8',
                'except': ['10.0.1.0/24']
            }
        })
        self.assertIsNotNone(peer.ip_block)
        self.assertEqual(peer.ip_block['cidr'], '10.0.0.0/8')
    
    def test_parse_rule_ingress(self):
        """Parse ingress rule."""
        rule = parse_rule({
            'from': [
                {'podSelector': {'matchLabels': {'app': 'api'}}},
                {'namespaceSelector': {'matchLabels': {'name': 'frontend'}}}
            ],
            'ports': [
                {'protocol': 'TCP', 'port': 80},
                {'protocol': 'TCP', 'port': 443}
            ]
        }, is_ingress=True)
        
        self.assertEqual(len(rule.peers), 2)
        self.assertEqual(len(rule.ports), 2)
        self.assertEqual(rule.ports[0].port, 80)
    
    def test_parse_rule_egress(self):
        """Parse egress rule."""
        rule = parse_rule({
            'to': [
                {'ipBlock': {'cidr': '0.0.0.0/0'}}
            ],
            'ports': [
                {'protocol': 'TCP', 'port': 53},
                {'protocol': 'UDP', 'port': 53}
            ]
        }, is_ingress=False)
        
        self.assertEqual(len(rule.peers), 1)
        self.assertIsNotNone(rule.peers[0].ip_block)
        self.assertEqual(len(rule.ports), 2)


class TestSensitiveNamespaces(unittest.TestCase):
    """Test sensitive namespace detection."""
    
    def test_kube_system_is_sensitive(self):
        """kube-system should be sensitive."""
        self.assertIn('kube-system', SENSITIVE_NAMESPACES)
    
    def test_common_infra_namespaces_sensitive(self):
        """Common infrastructure namespaces should be sensitive."""
        for ns in ['istio-system', 'cert-manager', 'argocd', 'monitoring']:
            self.assertIn(ns, SENSITIVE_NAMESPACES)
    
    def test_regular_namespace_not_sensitive(self):
        """Regular app namespaces should not be sensitive."""
        self.assertNotIn('default', SENSITIVE_NAMESPACES)
        self.assertNotIn('my-app', SENSITIVE_NAMESPACES)


class TestNetworkPolicyPort(unittest.TestCase):
    """Test NetworkPolicyPort functionality."""
    
    def test_port_summary_with_port(self):
        """Test port summary with specific port."""
        port = NetworkPolicyPort(protocol='TCP', port=80)
        self.assertEqual(port.summary(), 'TCP/80')
    
    def test_port_summary_all_ports(self):
        """Test port summary with no port (all ports)."""
        port = NetworkPolicyPort(protocol='TCP')
        self.assertEqual(port.summary(), 'TCP/*')
    
    def test_port_summary_range(self):
        """Test port summary with port range."""
        port = NetworkPolicyPort(protocol='TCP', port=8000, end_port=9000)
        self.assertEqual(port.summary(), 'TCP/8000-9000')
    
    def test_port_summary_named_port(self):
        """Test port summary with named port."""
        port = NetworkPolicyPort(protocol='TCP', port='http')
        self.assertEqual(port.summary(), 'TCP/http')


if __name__ == '__main__':
    unittest.main()
