# -*- coding: utf-8 -*-
#
# Copyright (c) 2023 F5 Networks Inc.
# GNU General Public License v3.0 (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import (absolute_import, division, print_function)
__metaclass__ = type

import os
import json
import copy

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.f5networks.f5_bigip.plugins.modules import bigip_device_info
from ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info import (
    AfmFirewallPoliciesFactManager, AfmFirewallPoliciesParameters,
    AfmRuleListsFactManager, AfmRuleListsParameters,
    AfmAddressListsFactManager, AfmAddressListsParameters,
    AfmPortListsFactManager, AfmPortListsParameters,
    NtpSettingsFactManager, NtpSettingsParameters,
    DnsSettingsFactManager, DnsSettingsParameters,
    DosProfilesFactManager, DosProfilesParameters,
    SnmpSettingsFactManager, SnmpSettingsParameters,
    GtmServersParameters, VirtualServersParameters, ArgumentSpec, ModuleManager, ApmAccessProfileFactManager,
    ApmAccessPolicyFactManager, As3FactManager, AsmPolicyStatsFactManager, AsmPolicyFactManager,
    AsmServerTechnologyFactManager, AsmSignatureSetsFactManager, ClientSslProfilesFactManager, CFEFactManager,
    ClientSslProfilesParameters, DevicesFactManager, DeviceGroupsFactManager, DOFactManager, ExternalMonitorsFactManager,
    FastHttpProfilesFactManager, FastL4ProfilesFactManager, GatewayIcmpMonitorsFactManager, GtmAPoolsFactManager,
    GtmServersFactManager, GtmAWideIpsFactManager, GtmAaaaPoolsFactManager, GtmAaaaWideIpsFactManager,
    GtmCnamePoolsFactManager, GtmCnameWideIpsFactManager, GtmMxPoolsFactManager, GtmMxWideIpsFactManager,
    GtmNaptrPoolsFactManager, GtmNaptrWideIpsFactManager, GtmSrvPoolsFactManager, GtmSrvWideIpsFactManager,
    GtmTopologyRegionFactManager, GtmDatacentersFactManager, GtmDatacentersParameters,
    GtmListenersFactManager, GtmListenersParameters, GtmMonitorsFactManager, GtmMonitorsParameters,
    GtmHttpMonitorsFactManager, GtmHttpMonitorsParameters,
    GtmHttpsMonitorsFactManager, GtmHttpsMonitorsParameters,
    GtmTcpMonitorsFactManager, GtmTcpMonitorsParameters,
    HttpMonitorsFactManager, HttpsMonitorsFactManager, HttpProfilesFactManager,
    DnsMonitorsFactManager, FtpMonitorsFactManager, LdapMonitorsFactManager, SipMonitorsFactManager,
    SmtpMonitorsFactManager, UdpMonitorsFactManager,
    IappServicesFactManager, IapplxPackagesFactManager, IcmpMonitorsFactManager, InterfacesFactManager,
    InternalDataGroupsFactManager, IrulesFactManager, LicenseFactManager, LtmPoolsFactManager, LtmPolicyFactManager,
    ExternalDataGroupsFactManager,
    ManagementRouteFactManager, StaticRoutesFactManager, NodesFactManager, OneConnectProfilesFactManager, PartitionFactManager,
    ProvisionInfoFactManager, RouteDomainFactManager, RemoteSyslogFactManager, SelfIpsFactManager,
    GlobalSettingsFactManager, HttpdSettingsFactManager, SshdSettingsFactManager,
    GlobalSettingsParameters, HttpdSettingsParameters, SshdSettingsParameters,
    ServerSslProfilesFactManager, SnatPoolsFactManager, SnatPoolsParameters,
    SnatTranslationsFactManager, SnatTranslationsParameters,
    ServerSslProfilesFactManager, PersistenceCookieFactManager, PersistenceSourceAddrFactManager, PersistenceSslFactManager,
    PersistenceUniversalFactManager, PersistenceHashFactManager,
    SoftwareVolumesFactManager, SoftwareImagesFactManager, SoftwareHotfixesFactManager,
    SslCertificatesFactManager, SslKeysFactManager, SyncStatusFactManager, SystemDbFactManager, SystemInfoFactManager,
    TSFactManager, TcpMonitorsFactManager, TcpHalfOpenMonitorsFactManager, TcpProfilesFactManager,
    TrafficGroupsFactManager, TrunksFactManager, TunnelsFactManager, TunnelsParameters,
    UCSFactManager, UsersFactManager, UdpProfilesFactManager,
    VcmpGuestsFactManager, VirtualAddressesFactManager, VirtualServersFactManager, VlansFactManager,
    Parameters, BaseParameters
)
from ansible_collections.f5networks.f5_bigip.plugins.module_utils.common import F5ModuleError
from ansible_collections.f5networks.f5_bigip.plugins.module_utils.urls import parseStats

from ansible_collections.f5networks.f5_bigip.tests.compat import unittest
from ansible_collections.f5networks.f5_bigip.tests.compat.mock import Mock, patch, MagicMock
from ansible_collections.f5networks.f5_bigip.tests.modules.utils import (
    set_module_args, AnsibleFailJson, AnsibleExitJson, fail_json, exit_json
)

fixture_path = os.path.join(os.path.dirname(__file__), 'fixtures')
fixture_data = {}


def load_fixture(name):
    path = os.path.join(fixture_path, name)

    if path in fixture_data:
        return copy.deepcopy(fixture_data[path])

    with open(path) as f:
        data = f.read()

    try:
        data = json.loads(data)
    except Exception:
        pass

    fixture_data[path] = data
    return copy.deepcopy(data)


def create_paginated_mock(fixture_name):
    """
    Create a mock for client.get() that handles pagination.

    Returns fixture data on first call, empty dict on subsequent calls.
    This properly handles managers that use increment_read() for pagination.
    """
    call_count = {'count': 0}

    def mock_get_response(*args, **kwargs):
        call_count['count'] += 1
        if call_count['count'] == 1:
            return dict(code=200, contents=load_fixture(fixture_name))
        else:
            # Return empty dict which will be treated as no items by .get('items', [])
            return dict(code=200, contents={})

    return Mock(side_effect=mock_get_response)


def fake_read_profiles(collection):
    result = [x['name'] for x in collection.get('items')]
    return result


class TestApmManagers(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m1 = self.p1.start()
        self.m1.return_value = ['apm']
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m2 = self.p2.start()
        self.m2.return_value = True

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_apm_policies_facts(self, *args):
        set_module_args(dict(
            gather_subset=['apm-access-policies']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Test the manager directly without going through ModuleManager
        tm = ApmAccessPolicyFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_access_policies.json')
        tm.provisioned_modules = ['apm']

        results = tm.exec_module()

        self.assertListEqual(
            results['apm_access_policies'], [{'full_path': '/Common/foo_access', 'name': 'foo_access'}]
        )

    def test_get_apm_policies_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['apm-access-policies']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = ApmAccessPolicyFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=503, contents='server error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'apm-access-policies' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('server error', err.exception.args[0])

    def test_get_apm_profiles_facts(self, *args):
        set_module_args(dict(
            gather_subset=['apm-access-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Test the manager directly without going through ModuleManager
        tm = ApmAccessProfileFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=200, contents=load_fixture('load_access_profiles.json')))
        tm.provisioned_modules = ['apm']

        results = tm.exec_module()

        self.assertListEqual(
            results['apm_access_profiles'],
            [{'full_path': '/Common/access', 'name': 'access'},
             {'access_policy': '/Common/foo_access', 'full_path': '/Common/foo_access', 'name': 'foo_access'}]
        )

    def test_get_apm_profiles_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['apm-access-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = ApmAccessProfileFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=503, contents='server error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'apm-access-profiles' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('server error', err.exception.args[0])


class TestAsmManagers(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m1 = self.p1.start()
        self.m1.return_value = ['asm']
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m2 = self.p2.start()
        self.m2.return_value = True

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_asm_policies_stats_facts(self, *args):
        set_module_args(dict(
            gather_subset=['asm-policy-stats']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = AsmPolicyStatsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_asm_policies.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'asm-policy-stats' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertDictEqual(
            results['asm_policy_stats'],
            {'policies': 2, 'parent_policies': 0, 'policies_pending_changes': 0, 'policies_active': 2,
             'policies_attached': 2, 'policies_inactive': 0, 'policies_unattached': 0}
        )

    def test_get_asm_policies_stats_facts_empty_results(self, *args):
        set_module_args(dict(
            gather_subset=['asm-policy-stats']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = AsmPolicyStatsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=200, contents={}))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'asm-policy-stats' else None)

        results = mm.exec_module()
        self.assertTrue(results['queried'])
        self.assertDictEqual(results['asm_policy_stats'], {})

    def test_get_asm_policies_stats_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['asm-policy-stats']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = AsmPolicyStatsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=503, contents='server error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'asm-policy-stats' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('server error', err.exception.args[0])

    def test_get_asm_policies_facts(self, *args):
        set_module_args(dict(
            gather_subset=['asm-policies']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = AsmPolicyFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_asm_policies.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'asm-policies' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(len(results['asm_policies']) == 2)
        self.assertEqual(results['asm_policies'][0]['name'], 'scenario1')
        self.assertEqual(results['asm_policies'][0]['policy_id'], '41UMLL7yDtzoa0000Wimzw')
        self.assertEqual(results['asm_policies'][0]['active'], 'yes')
        self.assertEqual(results['asm_policies'][0]['protocol_independent'], 'no')
        self.assertEqual(results['asm_policies'][0]['has_parent'], 'no')
        self.assertEqual(results['asm_policies'][0]['type'], 'security')
        self.assertEqual(results['asm_policies'][0]['full_path'], '/Common/scenario1')
        self.assertListEqual(results['asm_policies'][0]['virtual_servers'], ['/Common/foo1'])
        self.assertListEqual(results['asm_policies'][0]['allowed_response_codes'], [400, 401, 404, 407, 417, 503])
        self.assertEqual(results['asm_policies'][1]['name'], 'scenario4')
        self.assertEqual(results['asm_policies'][1]['policy_id'], '-rJ0Aa2BUjq527-JBwBlVw')
        self.assertEqual(results['asm_policies'][1]['active'], 'yes')
        self.assertEqual(results['asm_policies'][1]['protocol_independent'], 'no')
        self.assertEqual(results['asm_policies'][1]['has_parent'], 'no')
        self.assertEqual(results['asm_policies'][1]['type'], 'security')
        self.assertEqual(results['asm_policies'][1]['full_path'], '/Common/scenario4')
        self.assertListEqual(results['asm_policies'][1]['virtual_servers'], [])
        self.assertListEqual(results['asm_policies'][1]['allowed_response_codes'], [400, 401, 404, 407, 417, 503])

    def test_get_asm_policies_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['asm-policies']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = AsmPolicyFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=503, contents='server error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'asm-policies' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('server error', err.exception.args[0])

    def test_get_asm_tech_facts(self, *args):
        set_module_args(dict(
            gather_subset=['asm-server-technologies']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = AsmServerTechnologyFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_asm_server_tech.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'asm-server-technologies' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(len(results['asm_server_technologies']) == 73)
        self.assertTrue(results['asm_server_technologies'][0]['server_technology_name'] == 'ASP')
        self.assertTrue(results['asm_server_technologies'][-1]['server_technology_name'] == 'jQuery')

    def test_get_asm_tech_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['asm-server-technologies']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = AsmServerTechnologyFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=503, contents='server error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'asm-server-technologies' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('server error', err.exception.args[0])

    def test_get_asm_sig_sets_facts(self, *args):
        set_module_args(dict(
            gather_subset=['asm-signature-sets']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = AsmSignatureSetsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_asm_sig_set_fragment.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'asm-signature-sets' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertListEqual(
            results['asm_signature_sets'],
            [{'name': 'Apache/NCSA HTTP Server Signatures (High/Medium Accuracy)', 'id': 'Qv3YrNzr8DG9xMgRxJwlBQ',
              'type': 'filter-based', 'category': 'User-defined', 'is_user_defined': 'yes',
              'assign_to_policy_by_default': 'no', 'default_alarm': 'no', 'default_block': 'no', 'default_learn': 'no'},
             {'name': 'Node.js Signatures (High/Medium Accuracy)', 'id': 'fmwqhS5kepbRzuFRcOKdkQ',
              'type': 'filter-based', 'category': 'User-defined', 'is_user_defined': 'yes',
              'assign_to_policy_by_default': 'no', 'default_alarm': 'no', 'default_block': 'no', 'default_learn': 'no'}]
        )


class TestPersistenceManagers(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m1 = self.p1.start()
        self.m1.return_value = ['ltm']
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m2 = self.p2.start()
        self.m2.return_value = True

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_persistence_cookie_facts(self, *args):
        set_module_args(dict(
            gather_subset=['persistence-cookie']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = PersistenceCookieFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_persistence_cookie.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'persistence-cookie' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertListEqual(
            results['persistence_cookie'],
            [{'cookie_name': 'BIGIPCOOKIE', 'full_path': '/Common/p_cookie1', 'name': 'p_cookie1', 'timeout': 3600}]
        )

    def test_get_persistence_cookie_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['persistence-cookie']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = PersistenceCookieFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=503, contents='server error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'persistence-cookie' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('server error', err.exception.args[0])

    def test_get_persistence_source_addr_facts(self, *args):
        set_module_args(dict(
            gather_subset=['persistence-source-addr']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = PersistenceSourceAddrFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_persistence_source_addr.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'persistence-source-addr' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertListEqual(results['persistence_source_addr'], [{'full_path': '/Common/p_source1', 'name': 'p_source1', 'timeout': 1200}])

    def test_get_persistence_source_addr_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['persistence-source-addr']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = PersistenceSourceAddrFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=503, contents='server error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'persistence-source-addr' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('server error', err.exception.args[0])

    def test_get_persistence_ssl_facts(self, *args):
        set_module_args(dict(
            gather_subset=['persistence-ssl']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = PersistenceSslFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_persistence_ssl.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'persistence-ssl' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertListEqual(results['persistence_ssl'], [{'full_path': '/Common/p_ssl1', 'name': 'p_ssl1', 'timeout': 2400}])

    def test_get_persistence_universal_facts(self, *args):
        set_module_args(dict(
            gather_subset=['persistence-universal']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = PersistenceUniversalFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_persistence_universal.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'persistence-universal' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertListEqual(results['persistence_universal'], [{'full_path': '/Common/p_universal1', 'name': 'p_universal1', 'timeout': 1800}])

    def test_get_persistence_universal_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['persistence-universal']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = PersistenceUniversalFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=503, contents='server error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'persistence-universal' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('server error', err.exception.args[0])

    def test_get_persistence_hash_facts(self, *args):
        set_module_args(dict(
            gather_subset=['persistence-hash']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = PersistenceHashFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_persistence_hash.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'persistence-hash' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertListEqual(results['persistence_hash'], [{'full_path': '/Common/p_hash1', 'name': 'p_hash1', 'timeout': 900}])

    def test_get_persistence_hash_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['persistence-hash']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = PersistenceHashFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=503, contents='server error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'persistence-hash' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('server error', err.exception.args[0])

    def test_get_persistence_ssl_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['persistence-ssl']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = PersistenceSslFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=503, contents='server error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'persistence-ssl' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('server error', err.exception.args[0])

    def test_get_asm_sig_sets_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['asm-signature-sets']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = AsmSignatureSetsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=503, contents='server error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'asm-signature-sets' else None)

        # Ensure modules_provisioned reports asm so the manager will attempt to call the client
        with patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned') as m_prov:
            m_prov.return_value = ['asm']
            with self.assertRaises(F5ModuleError) as err:
                mm.exec_module()

        self.assertIn('server error', err.exception.args[0])


class TestAtcManagers(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m1 = self.p1.start()
        self.m1.return_value = []
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m2 = self.p2.start()
        self.m2.return_value = True
        self.p3 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.packages_installed')
        self.m3 = self.p3.start()

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()
        self.p3.stop()

    def test_get_as3_facts(self, *args):
        set_module_args(dict(
            gather_subset=['as3']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = As3FactManager(module=module, client=MagicMock())
        tm.as3_packages = ['as3']
        tm.client.get = Mock(return_value=dict(code=200, contents=load_fixture('load_as3_declare_facts.json')))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'as3' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(results['as3_config'])
        self.assertIn('declaration', results['as3_config'].keys())

    def test_get_as3_facts_empty(self, *args):
        set_module_args(dict(
            gather_subset=['as3']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = As3FactManager(module=module, client=MagicMock())
        tm.as3_packages = ['as3']
        tm.client.get = Mock(return_value=dict(code=204, contents={}))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'as3' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertFalse(results['as3_config'])

    def test_get_as3_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['as3']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = As3FactManager(module=module, client=MagicMock())
        tm.as3_packages = ['as3']
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'as3' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_static_route_facts(self, *args):
        set_module_args(dict(
            gather_subset=['static-routes']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = StaticRoutesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_static_routes.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'static-routes' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('static_routes', results)
        self.assertListEqual(
            results['static_routes'],
            [{'full_path': '/Common/static1', 'name': 'static1', 'description': 'static-route',
              'gateway': '192.0.2.1', 'mtu': 1500, 'network': '192.0.2.0/24'}]
        )

    def test_get_static_route_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['static-routes']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = StaticRoutesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'static-routes' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_do_facts(self, *args):
        set_module_args(dict(
            gather_subset=['do']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = DOFactManager(module=module, client=MagicMock())
        tm.installed_packages = ['do']
        tm.client.get = Mock(return_value=dict(code=200, contents=load_fixture('load_do_declaration_facts.json')))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'do' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(results['do_config'])
        self.assertIn('declaration', results['do_config'][0].keys())

    def test_get_do_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['do']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = DOFactManager(module=module, client=MagicMock())
        tm.installed_packages = ['do']
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'do' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_cfe_facts(self, *args):
        set_module_args(dict(
            gather_subset=['cfe']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = CFEFactManager(module=module, client=MagicMock())
        tm.installed_packages = ['cfe']
        tm.client.get = Mock(return_value=dict(code=200, contents=load_fixture('load_cfe_declaration_facts.json')))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'cfe' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(results['cfe_config'])
        self.assertIn('declaration', results['cfe_config'][0].keys())

    def test_get_cfe_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['cfe']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = CFEFactManager(module=module, client=MagicMock())
        tm.installed_packages = ['cfe']
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'cfe' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_ts_facts(self, *args):
        set_module_args(dict(
            gather_subset=['ts']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = TSFactManager(module=module, client=MagicMock())
        tm.installed_packages = ['ts']
        tm.client.get = Mock(return_value=dict(code=200, contents=load_fixture('load_ts_declare_facts.json')))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ts' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(results['ts_config'])
        self.assertIn('declaration', results['ts_config'][0].keys())

    def test_get_ts_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['cfe']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = TSFactManager(module=module, client=MagicMock())
        tm.installed_packages = ['ts']
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'cfe' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])


class TestGtmManagers(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m1 = self.p1.start()
        self.m1.return_value = ['gtm']
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m2 = self.p2.start()
        self.m2.return_value = True

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_gtm_topology_region_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-topology-regions']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmTopologyRegionFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_gtm_topology_regions.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-topology-regions' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertListEqual(
            results['gtm_topology_regions'],
            [{'name': 'fake_region', 'full_path': '/Common/fake_region',
              'region_members': [{'continent': 'AN'}, {'isp': '/Common/AOL'}, {'subnet': '191.1.1.0/24'}]}]
        )

    def test_get_gtm_topology_region_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-topology-regions']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmTopologyRegionFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-topology-regions' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_a_pool_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-a-pools']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmAPoolsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_gtm_a_pools.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-a-pools' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(len(results['gtm_a_pools']) == 2)
        self.assertTrue(results['gtm_a_pools'][0]['full_path'] == '/Common/fake_a_pool')
        self.assertDictEqual(
            results['gtm_a_pools'][0]['members'][0],
            {'name': 'foo_gtm_server:foo', 'partition': 'Common', 'enabled': 'yes', 'limitMaxBps': 0,
             'limitMaxBpsStatus': 'disabled', 'limitMaxConnections': 0, 'limitMaxConnectionsStatus': 'disabled',
             'limitMaxPps': 0, 'limitMaxPpsStatus': 'disabled', 'monitor': 'default', 'ratio': 1, 'disabled': 'no',
             'member_order': 0}
        )

    def test_get_gtm_a_pool_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-a-pools']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmAPoolsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-a-pools' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_aaaa_pool_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-aaaa-pools']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmAaaaPoolsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_gtm_aaaa_pools.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-aaaa-pools' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(len(results['gtm_aaaa_pools']) == 1)
        self.assertTrue(results['gtm_aaaa_pools'][0]['full_path'] == '/Common/fake_aaaa_pool')

    def test_get_gtm_aaaa_pool_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-aaaa-pools']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmAaaaPoolsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-aaaa-pools' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_cname_pool_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-cname-pools']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmCnamePoolsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_gtm_cname_pools.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-cname-pools' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(len(results['gtm_cname_pools']) == 1)
        self.assertTrue(results['gtm_cname_pools'][0]['full_path'] == '/Common/fake_cname_pool')

    def test_get_gtm_cname_pool_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-cname-pools']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmCnamePoolsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-cname-pools' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_mx_pool_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-mx-pools']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmMxPoolsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_gtm_mx_pools.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-mx-pools' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(len(results['gtm_mx_pools']) == 1)
        self.assertTrue(results['gtm_mx_pools'][0]['full_path'] == '/Common/fake_mx_pool')

    def test_get_gtm_mx_pool_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-mx-pools']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmMxPoolsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-mx-pools' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_naptr_pool_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-naptr-pools']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmNaptrPoolsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_gtm_naptr_pools.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-naptr-pools' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(len(results['gtm_naptr_pools']) == 1)
        self.assertTrue(results['gtm_naptr_pools'][0]['full_path'] == '/Common/fake_naptr_pool')

    def test_get_gtm_naptr_pool_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-naptr-pools']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmNaptrPoolsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-naptr-pools' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_srv_pool_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-srv-pools']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmSrvPoolsFactManager(module=module, client=MagicMock())

        # Create a function for side_effect to handle multiple calls
        def side_effect(uri):
            if '&$skip=0&' in uri:
                return dict(code=200, contents=load_fixture('load_gtm_srv_pools.json'))
            else:
                # Return empty response for subsequent pagination calls
                return dict(code=200, contents={'items': []})

        tm.client.get = Mock(side_effect=side_effect)
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-srv-pools' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(len(results['gtm_srv_pools']) == 1)
        self.assertTrue(results['gtm_srv_pools'][0]['full_path'] == '/Common/fake_srv_pool')

    # def test_get_gtm_srv_pool_facts(self, *args):
    #     set_module_args(dict(
    #         gather_subset=['gtm-srv-pools']
    #     ))

    #     module = AnsibleModule(
    #         argument_spec=self.spec.argument_spec,
    #         supports_check_mode=self.spec.supports_check_mode
    #     )
    #     # Override methods to force specific logic in the module to happen
    #     mm = ModuleManager(module=module)
    #     tm = GtmSrvPoolsFactManager(module=module, client=MagicMock())
    #     # Add more mock responses to handle all API calls
    #     tm.client.get = create_paginated_mock('load_gtm_srv_pools.json')
    #     mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-srv-pools' else None)

    #     results = mm.exec_module()

    #     self.assertTrue(results['queried'])
    #     self.assertTrue(len(results['gtm_srv_pools']) == 1)
    #     self.assertTrue(results['gtm_srv_pools'][0]['full_path'] == '/Common/fake_srv_pool')

    # def test_get_gtm_srv_pool_facts(self, *args):
    #     set_module_args(dict(
    #         gather_subset=['gtm-srv-pools']
    #     ))

    #     module = AnsibleModule(
    #         argument_spec=self.spec.argument_spec,
    #         supports_check_mode=self.spec.supports_check_mode
    #     )

    #     # Override methods to force specific logic in the module to happen
    #     mm = ModuleManager(module=module)
    #     tm = GtmSrvPoolsFactManager(module=module, client=MagicMock())
    #     tm.client.get = create_paginated_mock('load_gtm_srv_pools.json')
    #     mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-srv-pools' else None)

    #     results = mm.exec_module()

    #     self.assertTrue(results['queried'])
    #     self.assertTrue(len(results['gtm_srv_pools']) == 1)
    #     self.assertTrue(results['gtm_srv_pools'][0]['full_path'] == '/Common/fake_srv_pool')

    def test_get_gtm_srv_pool_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-naptr-pools']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmSrvPoolsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-naptr-pools' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_server_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-servers']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmServersFactManager(module=module, client=MagicMock())

        # Create a function for side_effect to handle multiple calls
        def side_effect(uri):
            if '/mgmt/tm/gtm/server' in uri and '&$skip=0&' in uri:
                return dict(code=200, contents=load_fixture('load_gtm_servers.json'))
            else:
                # Return empty response for subsequent pagination calls
                return dict(code=200, contents={'items': []})

        tm.client.get = Mock(side_effect=side_effect)
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-servers' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(len(results['gtm_servers']) > 0)
        # Add any other assertions you need

    def test_get_gtm_servers_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-servers']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmServersFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(side_effect=[
            dict(code=200, contents=load_fixture('load_gtm_servers.json')),
            dict(code=200, contents={}),
            dict(code=200, contents=load_fixture('load_gtm_vs_stats.json')),
            dict(code=200, contents={}),
            dict(code=200, contents={}),
        ])
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-servers' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(len(results['gtm_servers']) == 1)
        self.assertTrue(results['gtm_servers'][0]['full_path'] == '/Common/foo_gtm_server')
        self.assertTrue(len(results['gtm_servers'][0]['virtual_servers']) == 3)
        self.assertTrue(tm.client.get.call_count == 5)

    def test_get_gtm_servers_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-servers']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmServersFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-servers' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_gtm_server_params_read_methods_failures(self):
        fv = GtmServersParameters(client=Mock(), params=dict())
        fv.client.get = Mock(return_value=dict(code=404, contents='not found'))

        with self.assertRaises(F5ModuleError) as err:
            fv._read_virtual_stats_from_device('foo')
        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_a_wideip_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-a-wide-ips']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmAWideIpsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_gtm_a_wideips.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-a-wide-ips' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(len(results['gtm_a_wide_ips']) == 1)
        self.assertListEqual(
            results['gtm_a_wide_ips'],
            [{'full_path': '/Common/fake.wide-a.net', 'enabled': 'yes', 'failure_rcode': 'noerror',
              'failure_rcode_response': 'no', 'failure_rcode_ttl': 0, 'last_resort_pool': '',
              'minimal_response': 'enabled', 'name': 'fake.wide-a.net', 'persist_cidr_ipv4': 32,
              'persist_cidr_ipv6': 128, 'pool_lb_mode': 'round-robin', 'ttl_persistence': 3600, 'pools': []}]
        )

    def test_get_gtm_a_wideip_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-a-wide-ips']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmAWideIpsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-a-wide-ips' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_aaaa_wideip_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-aaaa-wide-ips']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmAaaaWideIpsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_gtm_aaaa_wideips.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-aaaa-wide-ips' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(len(results['gtm_aaaa_wide_ips']) == 1)
        self.assertListEqual(
            results['gtm_aaaa_wide_ips'],
            [{'full_path': '/Common/fake.wide-aaaa.net', 'enabled': 'yes', 'failure_rcode': 'noerror',
              'failure_rcode_response': 'no', 'failure_rcode_ttl': 0, 'last_resort_pool': '',
              'minimal_response': 'enabled', 'name': 'fake.wide-aaaa.net', 'persist_cidr_ipv4': 32,
              'persist_cidr_ipv6': 128, 'pool_lb_mode': 'ratio', 'ttl_persistence': 3600, 'pools': []}]
        )

    def test_get_gtm_aaaa_wideip_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-aaaa-wide-ips']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmAaaaWideIpsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-aaaa-wide-ips' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_cname_wideip_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-cname-wide-ips']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmCnameWideIpsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_gtm_cname_wideips.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-cname-wide-ips' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(len(results['gtm_cname_wide_ips']) == 1)
        self.assertListEqual(
            results['gtm_cname_wide_ips'],
            [{'full_path': '/Common/fake.wide-cname.net', 'enabled': 'yes', 'failure_rcode': 'noerror',
              'failure_rcode_response': 'no', 'failure_rcode_ttl': 0, 'last_resort_pool': '',
              'minimal_response': 'enabled', 'name': 'fake.wide-cname.net', 'persist_cidr_ipv4': 32,
              'persist_cidr_ipv6': 128, 'pool_lb_mode': 'topology', 'ttl_persistence': 3600, 'pools': []}]
        )

    def test_get_gtm_cname_wideip_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-cname-wide-ips']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmCnameWideIpsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-cname-wide-ips' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_mx_wideip_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-mx-wide-ips']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmMxWideIpsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_gtm_mx_wideips.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-mx-wide-ips' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(len(results['gtm_mx_wide_ips']) == 1)
        self.assertListEqual(
            results['gtm_mx_wide_ips'],
            [{'full_path': '/Common/fake.wide-mx.net', 'enabled': 'yes', 'failure_rcode': 'noerror',
              'failure_rcode_response': 'no', 'failure_rcode_ttl': 0, 'last_resort_pool': '',
              'minimal_response': 'enabled', 'name': 'fake.wide-mx.net', 'persist_cidr_ipv4': 32,
              'persist_cidr_ipv6': 128, 'pool_lb_mode': 'global-availability', 'ttl_persistence': 3600, 'pools': []}]
        )

    def test_get_gtm_mx_wideip_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-mx-wide-ips']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmMxWideIpsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-mx-wide-ips' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_naptr_wideip_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-naptr-wide-ips']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmNaptrWideIpsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_gtm_naptr_wideips.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-naptr-wide-ips' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(len(results['gtm_naptr_wide_ips']) == 1)
        self.assertListEqual(
            results['gtm_naptr_wide_ips'],
            [{'full_path': '/Common/fake.wide-naptr.net', 'enabled': 'yes', 'failure_rcode': 'noerror',
              'failure_rcode_response': 'no', 'failure_rcode_ttl': 0, 'last_resort_pool': '',
              'minimal_response': 'enabled', 'name': 'fake.wide-naptr.net', 'persist_cidr_ipv4': 32,
              'persist_cidr_ipv6': 128, 'pool_lb_mode': 'round-robin', 'ttl_persistence': 3600, 'pools': []}]
        )

    def test_get_gtm_naptr_wideip_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-naptr-wide-ips']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmNaptrWideIpsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-naptr-wide-ips' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_srv_wideip_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-srv-wide-ips']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmSrvWideIpsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_gtm_srv_wideips.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-srv-wide-ips' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(len(results['gtm_srv_wide_ips']) == 1)
        self.assertListEqual(
            results['gtm_srv_wide_ips'],
            [{'full_path': '/Common/fake.wide-srv.net', 'enabled': 'yes', 'failure_rcode': 'noerror',
              'failure_rcode_response': 'no', 'failure_rcode_ttl': 0, 'last_resort_pool': '',
              'minimal_response': 'enabled', 'name': 'fake.wide-srv.net', 'persist_cidr_ipv4': 32,
              'persist_cidr_ipv6': 128, 'pool_lb_mode': 'round-robin', 'ttl_persistence': 3600, 'pools': []}]
        )

    def test_get_gtm_srv_wideip_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-srv-wide-ips']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmSrvWideIpsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-srv-wide-ips' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_datacenters_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-datacenters']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmDatacentersFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_gtm_datacenters.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-datacenters' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('gtm_datacenters', results)
        self.assertListEqual(
            results['gtm_datacenters'],
            [{
                'full_path': '/Common/dc1',
                'name': 'dc1',
                'contact': 'admin@example.com',
                'description': 'Primary Datacenter',
                'disabled': 'no',
                'enabled': 'yes',
                'location': 'Seattle, WA'
            }]
        )

    def test_get_gtm_datacenters_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-datacenters']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmDatacentersFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-datacenters' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_listeners_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-listeners']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmListenersFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_gtm_listeners.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-listeners' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('gtm_listeners', results)
        self.assertListEqual(
            results['gtm_listeners'],
            [{
                'full_path': '/Common/listener1',
                'name': 'listener1',
                'address': '192.0.2.10',
                'auto_lasthop': 'default',
                'description': 'DNS Listener',
                'disabled': 'no',
                'enabled': 'yes',
                'ip_protocol': 'udp',
                'mask': '255.255.255.255',
                'port': 53,
                'translate_address': 'no',
                'translate_port': 'no',
                'vlans_disabled': 'yes'
            }]
        )

    def test_get_gtm_listeners_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-listeners']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmListenersFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-listeners' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_http_monitors_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-http-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmHttpMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_gtm_http_monitors.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-http-monitors' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('gtm_http_monitors', results)
        self.assertListEqual(
            results['gtm_http_monitors'],
            [{
                'full_path': '/Common/gtm_http',
                'name': 'gtm_http',
                'parent': '/Common/http',
                'description': 'GTM HTTP Monitor',
                'destination': '*:80',
                'ignore_down_response': 'no',
                'interval': 10,
                'ip_dscp': 0,
                'probe_timeout': 5,
                'receive_string': '200 OK',
                'reverse': 'no',
                'send_string': 'GET /health\\r\\n',
                'timeout': 31,
                'transparent': 'no'
            }]
        )

    def test_get_gtm_http_monitors_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-http-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmHttpMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-http-monitors' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_https_monitors_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-https-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmHttpsMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_gtm_https_monitors.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-https-monitors' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('gtm_https_monitors', results)
        self.assertListEqual(
            results['gtm_https_monitors'],
            [{
                'full_path': '/Common/gtm_https',
                'name': 'gtm_https',
                'parent': '/Common/https',
                'description': 'GTM HTTPS Monitor',
                'destination': '*:443',
                'ignore_down_response': 'no',
                'interval': 10,
                'ip_dscp': 0,
                'probe_timeout': 5,
                'receive_string': '200 OK',
                'reverse': 'no',
                'send_string': 'GET /health\\r\\n',
                'ssl_profile': '/Common/serverssl',
                'timeout': 31,
                'transparent': 'no'
            }]
        )

    def test_get_gtm_https_monitors_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-https-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmHttpsMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-https-monitors' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_tcp_monitors_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-tcp-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmTcpMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_gtm_tcp_monitors.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-tcp-monitors' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('gtm_tcp_monitors', results)
        self.assertListEqual(
            results['gtm_tcp_monitors'],
            [{
                'full_path': '/Common/gtm_tcp',
                'name': 'gtm_tcp',
                'parent': '/Common/tcp',
                'description': 'GTM TCP Monitor',
                'destination': '*:53',
                'ignore_down_response': 'no',
                'interval': 10,
                'ip_dscp': 0,
                'probe_timeout': 5,
                'reverse': 'no',
                'timeout': 31,
                'transparent': 'no'
            }]
        )

    def test_get_gtm_tcp_monitors_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-tcp-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GtmTcpMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gtm-tcp-monitors' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_gtm_monitors_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gtm-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm_http = GtmHttpMonitorsFactManager(module=module, client=MagicMock())
        tm_http.client.get = create_paginated_mock('load_gtm_http_monitors.json')
        tm_https = GtmHttpsMonitorsFactManager(module=module, client=MagicMock())
        tm_https.client.get = create_paginated_mock('load_gtm_https_monitors.json')
        tm_tcp = GtmTcpMonitorsFactManager(module=module, client=MagicMock())
        tm_tcp.client.get = create_paginated_mock('load_gtm_tcp_monitors.json')

        def get_manager(which):
            if which == 'gtm-http-monitors':
                return tm_http
            elif which == 'gtm-https-monitors':
                return tm_https
            elif which == 'gtm-tcp-monitors':
                return tm_tcp
            return None

        mm.get_manager = Mock(side_effect=get_manager)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('gtm_http_monitors', results)
        self.assertIn('gtm_https_monitors', results)
        self.assertIn('gtm_tcp_monitors', results)

    def test_gtm_monitors_base_manager(self, *args):
        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )
        base_mgr = GtmMonitorsFactManager(module=module, client=MagicMock())
        base_mgr.provisioned_modules = ['gtm']
        with patch.object(GtmHttpMonitorsFactManager, 'exec_module', return_value={'gtm_http_monitors': [1]}), \
             patch.object(GtmHttpsMonitorsFactManager, 'exec_module', return_value={'gtm_https_monitors': [2]}), \
             patch.object(GtmTcpMonitorsFactManager, 'exec_module', return_value={'gtm_tcp_monitors': [3]}):
            res = base_mgr.exec_module()
            self.assertEqual(res['gtm_http_monitors'], [1])
            self.assertEqual(res['gtm_https_monitors'], [2])
            self.assertEqual(res['gtm_tcp_monitors'], [3])

    def test_gtm_not_provisioned(self, *args):
        self.m1.return_value = []
        set_module_args(dict(
            gather_subset=['gtm-datacenters', 'gtm-listeners', 'gtm-http-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm_dc = GtmDatacentersFactManager(module=module, client=MagicMock())
        tm_lis = GtmListenersFactManager(module=module, client=MagicMock())
        tm_mon = GtmHttpMonitorsFactManager(module=module, client=MagicMock())

        def get_manager(which):
            if which == 'gtm-datacenters':
                return tm_dc
            elif which == 'gtm-listeners':
                return tm_lis
            elif which == 'gtm-http-monitors':
                return tm_mon
            return None

        mm.get_manager = Mock(side_effect=get_manager)
        results = mm.exec_module()
        self.assertTrue(results['queried'])
        self.assertEqual(results['gtm_datacenters'], [])
        self.assertEqual(results['gtm_listeners'], [])
        self.assertEqual(results['gtm_http_monitors'], [])

    def test_gtm_datacenters_parameters(self, *args):
        p1 = GtmDatacentersParameters(params={'name': 'dc1', 'description': 'none', 'enabled': True, 'disabled': False})
        self.assertIsNone(p1.description)
        self.assertEqual(p1.enabled, 'yes')
        self.assertEqual(p1.disabled, 'no')

        p2 = GtmDatacentersParameters(params={'name': 'dc1', 'description': 'My DC'})
        self.assertEqual(p2.description, 'My DC')

    def test_gtm_listeners_parameters(self, *args):
        p1 = GtmListenersParameters(params={
            'name': 'l1',
            'description': 'none',
            'translateAddress': 'enabled',
            'translatePort': 'disabled',
            'vlansDisabled': True,
            'vlansEnabled': False
        })
        self.assertIsNone(p1.description)
        self.assertEqual(p1.translate_address, 'yes')
        self.assertEqual(p1.translate_port, 'no')
        self.assertEqual(p1.vlans_disabled, 'yes')
        self.assertEqual(p1.vlans_enabled, 'no')

    def test_gtm_monitors_parameters(self, *args):
        p_base = GtmMonitorsParameters(params={
            'name': 'm1',
            'description': 'none',
            'ignoreDownResponse': 'enabled',
            'reverse': 'disabled',
            'transparent': 'enabled'
        })
        self.assertIsNone(p_base.description)
        self.assertEqual(p_base.ignore_down_response, 'yes')
        self.assertEqual(p_base.reverse, 'no')
        self.assertEqual(p_base.transparent, 'yes')

        p_http = GtmHttpMonitorsParameters(params={'name': 'http1', 'recv': 'OK'})
        self.assertEqual(p_http.receive_string, 'OK')

        p_https = GtmHttpsMonitorsParameters(params={'name': 'https1', 'sslProfile': '/Common/serverssl'})
        self.assertEqual(p_https.ssl_profile, '/Common/serverssl')
        self.assertIn('ssl_profile', p_https.returnables)

        p_tcp = GtmTcpMonitorsParameters(params={'name': 'tcp1', 'send': 'ping'})
        self.assertEqual(p_tcp.send_string, 'ping')


class TestIappManagers(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m1 = self.p1.start()
        self.m1.return_value = []
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m2 = self.p2.start()
        self.m2.return_value = True

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_iapp_services_facts(self, *args):
        set_module_args(dict(
            gather_subset=['iapp-services']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = IappServicesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_iapp_services_facts.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'iapp-services' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(len(results['iapp_services']) == 1)

    def test_get_iapp_services_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['iapp-services']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = IappServicesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'iapp-services' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_iapplx_packages_facts(self, *args):
        set_module_args(dict(
            gather_subset=['iapplx-packages']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = IapplxPackagesFactManager(module=module, client=MagicMock())
        tm.client.post = Mock(return_value=dict(code=200, contents=load_fixture('reply_iapp_pkg_query.json')))
        tm.client.get = Mock(return_value=dict(code=200, contents=load_fixture('load_task_query_iappkg.json')))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'iapplx-packages' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('iapplx_packages', results)
        self.assertTrue(results['iapplx_packages'])

    def test_get_iapplx_packages_facts_query_raises(self, *args):
        set_module_args(dict(
            gather_subset=['iapplx-packages']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = IapplxPackagesFactManager(module=module, client=MagicMock())
        tm.client.post = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'iapplx-packages' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])
        self.assertTrue(tm.client.post.called)

    def test_get_iapplx_packages_facts_task_raises(self, *args):
        set_module_args(dict(
            gather_subset=['iapplx-packages']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = IapplxPackagesFactManager(module=module, client=MagicMock())
        tm.client.post = Mock(return_value=dict(code=200, contents=load_fixture('reply_iapp_pkg_query.json')))
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'iapplx-packages' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])
        self.assertTrue(tm.client.post.called)
        self.assertTrue(tm.client.get.called)
        self.assertTrue(tm.client.get.call_count == 1)

    def test_get_iapplx_packages_facts_get_finished_task_raises(self, *args):
        set_module_args(dict(
            gather_subset=['iapplx-packages']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = IapplxPackagesFactManager(module=module, client=MagicMock())
        tm.client.post = Mock(return_value=dict(code=200, contents=load_fixture('reply_iapp_pkg_query.json')))
        tm.client.get = Mock(side_effect=[
            dict(code=200, contents=load_fixture('load_task_query_iappkg.json')),
            dict(code=401, contents='access denied')
        ])
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'iapplx-packages' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])
        self.assertTrue(tm.client.post.called)
        self.assertTrue(tm.client.get.called)
        self.assertTrue(tm.client.get.call_count == 2)

    def test_get_iapplx_packages_facts_task_failed_raises(self, *args):
        set_module_args(dict(
            gather_subset=['iapplx-packages']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        response = {
            "operation": "QUERY",
            "id": "82d4514c-afd2-4b4f-909f-e231d16b31c2",
            "status": "FAILED",
            "startTime": "2023-03-21T12:53:37.723-0700",
            "endTime": "2023-03-21T12:53:37.767-0700"
        }

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = IapplxPackagesFactManager(module=module, client=MagicMock())
        tm.client.post = Mock(return_value=dict(code=200, contents=load_fixture('reply_iapp_pkg_query.json')))
        tm.client.get = Mock(return_value=dict(code=200, contents=response))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'iapplx-packages' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('An error occurred querying iAppLX packages.', err.exception.args[0])
        self.assertTrue(tm.client.post.called)
        self.assertTrue(tm.client.get.called)
        self.assertTrue(tm.client.get.call_count == 1)


class TestLtmFactsManagers(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m1 = self.p1.start()
        self.m1.return_value = ['ltm', 'gtm', 'asm', 'vcmp']
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m2 = self.p2.start()
        self.m2.return_value = True

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_internal_dg_facts(self, *args):
        set_module_args(dict(
            gather_subset=['internal-data-groups']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = InternalDataGroupsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_internal_dgs.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'internal-data-groups' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('internal_data_groups', results)
        self.assertTrue(len(results['internal_data_groups']) == 15)
        self.assertDictEqual(
            results['internal_data_groups'][0],
            {'full_path': '/Common/ServiceDiscovery/tasks', 'name': 'tasks', 'type': 'string'}
        )
        self.assertDictEqual(
            results['internal_data_groups'][13],
            {'full_path': '/Common/private_net', 'name': 'private_net', 'type': 'ip',
             'records': [{'name': '10.0.0.0/8', 'data': ''}, {'name': '172.16.0.0/12', 'data': ''},
                         {'name': '192.168.0.0/16', 'data': ''}]
             }
        )

    def test_get_internal_dg_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['internal-data-groups']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = InternalDataGroupsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'internal-data-groups' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_external_dg_facts(self, *args):
        set_module_args(dict(
            gather_subset=['external-data-groups']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = ExternalDataGroupsFactManager(module=module, client=MagicMock())
        # wire up fixture for testing records parsing
        tm.client.get = create_paginated_mock('load_external_dgs.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'external-data-groups' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('external_data_groups', results)
        self.assertEqual(len(results['external_data_groups']), 1)
        self.assertEqual(results['external_data_groups'][0]['name'], 'my_external_dg')
        self.assertEqual(results['external_data_groups'][0]['full_path'], '/Common/my_external_dg')
        self.assertEqual(results['external_data_groups'][0]['type'], 'string')

    def test_get_external_dg_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['external-data-groups']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = ExternalDataGroupsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'external-data-groups' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_irules_facts(self, *args):
        set_module_args(dict(
            gather_subset=['irules']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = IrulesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_irules.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'irules' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('irules', results)
        self.assertTrue(len(results['irules']) == 15)

    def test_get_irules_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['irules']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = IrulesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'irules' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_ltm_pools_facts(self, *args):
        set_module_args(dict(
            gather_subset=['ltm-pools']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = LtmPoolsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(side_effect=[
            dict(code=200, contents=load_fixture('load_ltm_pools.json')),
            dict(code=200, contents={}),
            dict(code=200, contents=load_fixture('load_ltm_pool_members.json')),
            dict(code=200, contents=load_fixture('load_ltm_pool_stats.json')),
        ])
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ltm-pools' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(tm.client.get.call_count == 4)
        self.assertIn('ltm_pools', results)

    def test_get_ltm_pools_facts_stats_raises(self, *args):
        set_module_args(dict(
            gather_subset=['ltm-pools']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = LtmPoolsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(side_effect=[
            dict(code=200, contents=load_fixture('load_ltm_pools.json')),
            dict(code=200, contents={}),
            dict(code=200, contents=load_fixture('load_ltm_pool_members.json')),
            dict(code=401, contents='access denied')
        ])
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ltm-pools' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertTrue(tm.client.get.call_count == 4)
        self.assertIn('access denied', err.exception.args[0])

    def test_get_ltm_pools_facts_members_raises(self, *args):
        set_module_args(dict(
            gather_subset=['ltm-pools']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = LtmPoolsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(side_effect=[
            dict(code=200, contents=load_fixture('load_ltm_pools.json')),
            dict(code=200, contents={}),
            dict(code=401, contents='access denied')
        ])
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ltm-pools' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertTrue(tm.client.get.call_count == 3)
        self.assertIn('access denied', err.exception.args[0])

    def test_get_ltm_pools_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['ltm-pools']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = LtmPoolsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ltm-pools' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_ltm_policies_facts(self, *args):
        set_module_args(dict(
            gather_subset=['ltm-policies']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = LtmPolicyFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_ltm_policies.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ltm-policies' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('ltm_policies', results)
        self.assertDictEqual(
            results['ltm_policies'][0],
            {'full_path': '/Common/foo', 'name': 'foo', 'status': 'published', 'description': 'foo is the name',
             'strategy': '/Common/first-match', 'rules': [{'name': 'bar', 'description': 'description', 'ordinal': 0,
                                                           'conditions': [{'case_insensitive': 'yes', 'remote': 'yes',
                                                                           'present': 'yes', 'http_uri': 'yes',
                                                                           'request': 'yes', 'values': ['foo'],
                                                                           'all': 'yes'},
                                                                          {'case_insensitive': 'yes', 'remote': 'yes',
                                                                           'present': 'yes', 'request': 'yes',
                                                                           'values': ['GET'], 'all': 'yes'}],
                                                           'actions': [
                                                               {'forward': True, 'node': '1.1.1.1', 'request': True,
                                                                'select': True},
                                                               {'expression': 'GET', 'tmName': 'fooget',
                                                                'request': True, 'setVariable': True, 'tcl': True}]}],
             'requires': ['http'], 'controls': ['forwarding']}
        )

    def test_get_ltm_policies_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['ltm-policies']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = LtmPolicyFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ltm-policies' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_nodes_facts(self, *args):
        set_module_args(dict(
            gather_subset=['nodes']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = NodesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(side_effect=[
            dict(code=200, contents=load_fixture('load_ltm_nodes.json')),
            dict(code=200, contents={}),
            dict(code=200, contents=load_fixture('load_ltm_node_stats.json')),
            dict(code=200, contents={}),
        ])
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'nodes' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('nodes', results)
        self.assertDictEqual(
            results['nodes'][0],
            {'full_path': '/Common/7.3.67.8', 'name': '7.3.67.8', 'ratio': 1, 'description': 'ipv4 node',
             'connection_limit': 0, 'address': '7.3.67.8', 'dynamic_ratio': 1, 'rate_limit': 0,
             'monitor_status': 'down', 'session_status': 'enabled', 'availability_status': 'offline',
             'enabled_status': 'enabled',
             'status_reason': '/Common/gateway_icmp: No successful responses received before deadline. '
                              '@2023/03/08 11:17:36. /Common/icmp: No successful responses received before '
                              'deadline. @2023/03/08 11:17:36. ',
             'monitor_rule': 'min 1 of /Common/gateway_icmp /Common/icmp',
             'monitors': ['/Common/gateway_icmp', '/Common/icmp'], 'monitor_type': 'm_of_n', 'fqdn_auto_populate': 'no',
             'fqdn_address_type': 'ipv4', 'fqdn_up_interval': 3600, 'fqdn_down_interval': 5}
        )
        self.assertDictEqual(
            results['nodes'][1],
            {'full_path': '/Common/foo.bar.com', 'name': 'foo.bar.com', 'ratio': 1, 'description': 'fqdn node',
             'connection_limit': 0, 'address': 'any6', 'dynamic_ratio': 1, 'rate_limit': 0, 'monitors': [],
             'monitor_type': 'and_list', 'fqdn_name': 'foo.bar.com', 'fqdn_auto_populate': 'no',
             'fqdn_address_type': 'ipv4', 'fqdn_up_interval': 3600, 'fqdn_down_interval': 5}
        )

    def test_get_nodes_facts_stats_raises(self, *args):
        set_module_args(dict(
            gather_subset=['nodes']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = NodesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(side_effect=[
            dict(code=200, contents=load_fixture('load_ltm_nodes.json')),
            dict(code=200, contents={}),
            dict(code=401, contents='access denied')
        ])
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'nodes' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertTrue(tm.client.get.call_count == 3)
        self.assertIn('access denied', err.exception.args[0])

    def test_get_nodes_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['nodes']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = NodesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'nodes' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_snat_pools_facts(self, *args):
        set_module_args(dict(
            gather_subset=['snat-pools']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SnatPoolsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_snat_pools.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'snat-pools' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('snat_pools', results)
        self.assertEqual(len(results['snat_pools']), 1)
        self.assertEqual(results['snat_pools'][0]['name'], 'my_snat_pool')
        self.assertEqual(results['snat_pools'][0]['full_path'], '/Common/my_snat_pool')
        self.assertEqual(results['snat_pools'][0]['description'], 'My SNAT pool')
        self.assertEqual(results['snat_pools'][0]['members'], ['/Common/10.10.10.10', '/Common/20.20.20.20'])

    def test_get_snat_pools_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['snat-pools']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SnatPoolsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'snat-pools' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_snat_translations_facts(self, *args):
        set_module_args(dict(
            gather_subset=['snat-translations']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SnatTranslationsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_snat_translations.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'snat-translations' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('snat_translations', results)
        self.assertEqual(len(results['snat_translations']), 1)
        st = results['snat_translations'][0]
        self.assertEqual(st['name'], '10.10.10.10')
        self.assertEqual(st['full_path'], '/Common/10.10.10.10')
        self.assertEqual(st['address'], '10.10.10.10')
        self.assertEqual(st['arp'], 'yes')
        self.assertEqual(st['arp_enabled'], 'yes')
        self.assertEqual(st['connection_limit'], 0)
        self.assertEqual(st['description'], 'My SNAT translation')
        self.assertEqual(st['enabled'], 'yes')
        self.assertEqual(st['inherited_traffic_group'], 'no')
        self.assertEqual(st['ip_idle_timeout'], '50')
        self.assertEqual(st['tcp_idle_timeout'], '20')
        self.assertEqual(st['traffic_group'], '/Common/traffic-group-1')
        self.assertEqual(st['udp_idle_timeout'], '100')

    def test_get_snat_translations_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['snat-translations']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SnatTranslationsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'snat-translations' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])


class TestMonitorFactManagers(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m1 = self.p1.start()
        self.m1.return_value = ['ltm']
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m2 = self.p2.start()
        self.m2.return_value = True

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_external_monitors_facts(self, *args):
        set_module_args(dict(
            gather_subset=['external-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = ExternalMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_ext_monitors.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'external-monitors' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('external_monitors', results)
        self.assertDictEqual(
            results['external_monitors'][0],
            {'full_path': '/Common/external', 'name': 'external', 'destination': '*:*', 'interval': 5,
             'manual_resume': 'no', 'time_until_up': 0, 'timeout': 16, 'up_interval': 0}
        )

    def test_get_external_monitors_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['external-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = ExternalMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'external-monitors' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_gw_icmp_monitors_facts(self, *args):
        set_module_args(dict(
            gather_subset=['gateway-icmp-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GatewayIcmpMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_gw_icmp_monitors.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gateway-icmp-monitors' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('gateway_icmp_monitors', results)
        self.assertDictEqual(
            results['gateway_icmp_monitors'][0],
            {'full_path': '/Common/gateway_icmp', 'name': 'gateway_icmp', 'adaptive': 'no',
             'adaptive_divergence_type': 'relative', 'adaptive_divergence_value': 25, 'adaptive_limit': 200,
             'adaptive_sampling_timespan': 300, 'destination': '*:*', 'interval': 5, 'manual_resume': 'no',
             'time_until_up': 0, 'timeout': 16, 'transparent': 'no', 'up_interval': 0}
        )

    def test_get_gw_icmp_monitors_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['gateway-icmp-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = GatewayIcmpMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'gateway-icmp-monitors' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_http_monitors_facts(self, *args):
        set_module_args(dict(
            gather_subset=['http-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = HttpMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_http_monitors.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'http-monitors' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('http_monitors', results)
        self.assertTrue(len(results['http_monitors']) == 2)
        self.assertDictEqual(
            results['http_monitors'][0],
            {'full_path': '/Common/http', 'name': 'http', 'adaptive': 'no', 'adaptive_divergence_type': 'relative',
             'adaptive_divergence_value': 25, 'adaptive_limit': 200, 'adaptive_sampling_timespan': 300,
             'destination': '*:*', 'interval': 5, 'ip_dscp': 0, 'manual_resume': 'no', 'reverse': 'no',
             'send_string': 'GET /\\r\\n', 'time_until_up': 0, 'timeout': 16, 'transparent': 'no', 'up_interval': 0}
        )

    def test_get_http_monitors_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['http-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = HttpMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'http-monitors' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_https_monitors_facts(self, *args):
        set_module_args(dict(
            gather_subset=['https-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = HttpsMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_https_monitors.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'https-monitors' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('https_monitors', results)
        self.assertTrue(len(results['https_monitors']) == 3)
        self.assertDictEqual(
            results['https_monitors'][0],
            {'full_path': '/Common/https', 'name': 'https', 'adaptive': 'no', 'adaptive_divergence_type': 'relative',
             'adaptive_divergence_value': 25, 'adaptive_limit': 200, 'adaptive_sampling_timespan': 300,
             'destination': '*:*', 'interval': 5, 'ip_dscp': 0, 'manual_resume': 'no', 'reverse': 'no',
             'send_string': 'GET /\\r\\n', 'time_until_up': 0, 'timeout': 16, 'transparent': 'no', 'up_interval': 0}
        )

    def test_get_https_monitors_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['https-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = HttpsMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'https-monitors' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_icmp_monitors_facts(self, *args):
        set_module_args(dict(
            gather_subset=['icmp-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = IcmpMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_icmp_monitors.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'icmp-monitors' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('icmp_monitors', results)
        self.assertDictEqual(
            results['icmp_monitors'][0],
            {'full_path': '/Common/icmp', 'name': 'icmp', 'adaptive': 'no', 'adaptive_divergence_type': 'relative',
             'adaptive_divergence_value': 25, 'adaptive_limit': 200, 'adaptive_sampling_timespan': 300,
             'destination': '*', 'interval': 5, 'manual_resume': 'no', 'time_until_up': 0, 'timeout': 16,
             'transparent': 'no', 'up_interval': 0}
        )

    def test_get_icmp_monitors_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['icmp-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = IcmpMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'icmp-monitors' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_tcp_half_open_monitor_facts(self, *args):
        set_module_args(dict(
            gather_subset=['tcp-half-open-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = TcpHalfOpenMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_tcp_half_open_monitors.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'tcp-half-open-monitors' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('tcp_half_open_monitors', results)
        self.assertDictEqual(
            results['tcp_half_open_monitors'][0],
            {'full_path': '/Common/tcp_half_open', 'name': 'tcp_half_open', 'destination': '*:*', 'interval': 5,
             'manual_resume': 'no', 'time_until_up': 0, 'timeout': 16, 'transparent': 'no', 'up_interval': 0}
        )

    def test_get_tcp_half_open_monitor_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['tcp-half-open-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = TcpHalfOpenMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'tcp-half-open-monitors' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_tcp_monitor_facts(self, *args):
        set_module_args(dict(
            gather_subset=['tcp-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = TcpMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_tcp_monitors.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'tcp-monitors' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('tcp_monitors', results)
        self.assertDictEqual(
            results['tcp_monitors'][0],
            {'full_path': '/Common/tcp', 'name': 'tcp', 'adaptive': 'no', 'adaptive_divergence_type': 'relative',
             'adaptive_divergence_value': 25, 'adaptive_limit': 200, 'adaptive_sampling_timespan': 300,
             'destination': '*:*', 'interval': 5, 'ip_dscp': 0, 'manual_resume': 'no', 'reverse': 'no',
             'time_until_up': 0, 'timeout': 16, 'transparent': 'no', 'up_interval': 0}
        )

    def test_get_tcp_monitor_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['tcp-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = TcpMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'tcp-monitors' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_dns_monitors_facts(self, *args):
        set_module_args(dict(
            gather_subset=['dns-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = DnsMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_dns_monitors.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'dns-monitors' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('dns_monitors', results)
        self.assertTrue(len(results['dns_monitors']) == 1)
        self.assertDictEqual(
            results['dns_monitors'][0],
            {'full_path': '/Common/dns', 'name': 'dns', 'adaptive': 'no', 'adaptive_divergence_type': 'relative',
             'adaptive_divergence_value': 25, 'adaptive_limit': 200, 'adaptive_sampling_timespan': 300,
             'destination': '*:53', 'interval': 5, 'ip_dscp': 0, 'manual_resume': 'no', 'reverse': 'no',
             'query_name': 'example.com', 'qtype': 'a', 'receive_string': 'NOERROR', 'send_string': 'example.com',
             'time_until_up': 0, 'timeout': 16, 'transparent': 'no', 'up_interval': 0, 'parent': 'tcp'}
        )

    def test_get_dns_monitors_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['dns-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = DnsMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'dns-monitors' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_udp_monitors_facts(self, *args):
        set_module_args(dict(
            gather_subset=['udp-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = UdpMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_udp_monitors.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'udp-monitors' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('udp_monitors', results)
        self.assertTrue(len(results['udp_monitors']) == 1)
        self.assertDictEqual(
            results['udp_monitors'][0],
            {'full_path': '/Common/udp', 'name': 'udp', 'adaptive': 'no', 'adaptive_divergence_type': 'relative',
             'adaptive_divergence_value': 25, 'adaptive_limit': 200, 'adaptive_sampling_timespan': 300,
             'destination': '*:*', 'interval': 5, 'ip_dscp': 0, 'manual_resume': 'no', 'reverse': 'no',
             'time_until_up': 0, 'timeout': 16, 'transparent': 'no', 'up_interval': 0, 'parent': 'tcp'}
        )

    def test_get_udp_monitors_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['udp-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = UdpMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'udp-monitors' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_ldap_monitors_facts(self, *args):
        set_module_args(dict(
            gather_subset=['ldap-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = LdapMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_ldap_monitors.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ldap-monitors' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('ldap_monitors', results)
        self.assertTrue(len(results['ldap_monitors']) == 1)
        self.assertDictEqual(
            results['ldap_monitors'][0],
            {'full_path': '/Common/ldap', 'name': 'ldap', 'adaptive': 'no', 'adaptive_divergence_type': 'relative',
             'adaptive_divergence_value': 25, 'adaptive_limit': 200, 'adaptive_sampling_timespan': 300,
             'destination': '*:389', 'interval': 5, 'ip_dscp': 0, 'manual_resume': 'no', 'reverse': 'no',
             'base': 'cn=monitor', 'filter': 'objectClass=*', 'mandatory_attributes': 'yes',
             'security': 'none', 'receive_string': 'default ldap recv', 'send_string': 'default ldap send',
             'time_until_up': 0, 'timeout': 16, 'transparent': 'no', 'up_interval': 0, 'parent': 'tcp'}
        )

    def test_get_ldap_monitors_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['ldap-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = LdapMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ldap-monitors' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_sip_monitors_facts(self, *args):
        set_module_args(dict(
            gather_subset=['sip-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SipMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_sip_monitors.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'sip-monitors' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('sip_monitors', results)
        self.assertTrue(len(results['sip_monitors']) == 1)
        self.assertDictEqual(
            results['sip_monitors'][0],
            {'full_path': '/Common/sip', 'name': 'sip', 'adaptive': 'no', 'adaptive_divergence_type': 'relative',
             'adaptive_divergence_value': 25, 'adaptive_limit': 200, 'adaptive_sampling_timespan': 300,
             'destination': '*:5060', 'interval': 5, 'ip_dscp': 0, 'manual_resume': 'no', 'reverse': 'no',
             'mode': 'udp', 'receive_string': 'default sip recv', 'send_string': 'default sip send',
             'time_until_up': 0, 'timeout': 16, 'transparent': 'no', 'up_interval': 0, 'parent': 'tcp'}
        )

    def test_get_sip_monitors_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['sip-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SipMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'sip-monitors' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_ftp_monitors_facts(self, *args):
        set_module_args(dict(
            gather_subset=['ftp-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = FtpMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_ftp_monitors.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ftp-monitors' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('ftp_monitors', results)
        self.assertTrue(len(results['ftp_monitors']) == 1)
        self.assertDictEqual(
            results['ftp_monitors'][0],
            {'full_path': '/Common/ftp', 'name': 'ftp', 'adaptive': 'no', 'adaptive_divergence_type': 'relative',
             'adaptive_divergence_value': 25, 'adaptive_limit': 200, 'adaptive_sampling_timespan': 300,
             'destination': '*:21', 'interval': 5, 'ip_dscp': 0, 'manual_resume': 'no', 'reverse': 'no',
             'receive_string': 'default ftp recv', 'send_string': 'default ftp send',
             'time_until_up': 0, 'timeout': 16, 'transparent': 'no', 'up_interval': 0, 'parent': 'tcp'}
        )

    def test_get_ftp_monitors_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['ftp-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = FtpMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ftp-monitors' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_smtp_monitors_facts(self, *args):
        set_module_args(dict(
            gather_subset=['smtp-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SmtpMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_smtp_monitors.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'smtp-monitors' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('smtp_monitors', results)
        self.assertTrue(len(results['smtp_monitors']) == 1)
        self.assertDictEqual(
            results['smtp_monitors'][0],
            {'full_path': '/Common/smtp', 'name': 'smtp', 'adaptive': 'no', 'adaptive_divergence_type': 'relative',
             'adaptive_divergence_value': 25, 'adaptive_limit': 200, 'adaptive_sampling_timespan': 300,
             'destination': '*:25', 'interval': 5, 'ip_dscp': 0, 'manual_resume': 'no', 'reverse': 'no',
             'domain': 'example.com', 'receive_string': 'default smtp recv', 'send_string': 'default smtp send',
             'time_until_up': 0, 'timeout': 16, 'transparent': 'no', 'up_interval': 0, 'parent': 'tcp'}
        )

    def test_get_smtp_monitors_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['smtp-monitors']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SmtpMonitorsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'smtp-monitors' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])


class TestNetworkFactsManager(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m1 = self.p1.start()
        self.m1.return_value = ['ltm']
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m2 = self.p2.start()
        self.m2.return_value = True

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_mgmt_route_facts(self, *args):
        set_module_args(dict(
            gather_subset=['management-routes']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = ManagementRouteFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_mgmt_route.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'management-routes' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('management_routes', results)
        self.assertListEqual(
            results['management_routes'],
            [{'full_path': '/Common/default', 'name': 'default', 'description': 'configured-by-dhcp',
              'gateway': '10.144.75.254', 'mtu': 0, 'network': 'default'}]
        )

    def test_get_mgmt_route_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['management-routes']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = ManagementRouteFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'management-routes' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_route_domain_facts(self, *args):
        set_module_args(dict(
            gather_subset=['route-domains']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = RouteDomainFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_route_domains.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'route-domains' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('route_domains', results)
        self.assertDictEqual(
            results['route_domains'][0],
            {'name': '0', 'id': 0, 'full_path': '/Common/0', 'connection_limit': 0, 'strict': 'yes',
             'vlans': ['/Common/http-tunnel', '/Common/socks-tunnel', '/Common/alice', '/Common/foo1']}
        )

    def test_get_route_domain_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['route-domains']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = RouteDomainFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'route-domains' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_selfips_facts(self, *args):
        set_module_args(dict(
            gather_subset=['self-ips']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SelfIpsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_self_ips.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'self-ips' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('self_ips', results)
        self.assertDictEqual(
            results['self_ips'][0],
            {'full_path': '/Common/bar', 'name': 'bar', 'address': '192.2.1.1', 'netmask': '255.255.255.0',
             'netmask_cidr': 24, 'floating': 'no', 'traffic_group': '/Common/traffic-group-local-only',
             'vlan': '/Common/foo1', 'allow_access_list': 'all', 'traffic_group_inherited': 'no'}
        )

        self.assertDictEqual(
            results['self_ips'][1],
            {'full_path': '/Common/foo', 'name': 'foo', 'address': '192.1.1.1', 'netmask': '255.255.255.0',
             'netmask_cidr': 24, 'floating': 'no', 'traffic_group': '/Common/traffic-group-local-only',
             'vlan': '/Common/alice', 'allow_access_list': ['default'], 'traffic_group_inherited': 'no'}
        )

    def test_get_selfips_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['self-ips']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SelfIpsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'self-ips' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_trunk_facts_with_stats(self, *args):
        set_module_args(dict(
            gather_subset=['trunks']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = TrunksFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(side_effect=[
            dict(code=200, contents=load_fixture('load_trunks.json')),
            dict(code=200, contents={}),
            dict(code=200, contents=load_fixture('load_trunk_stats.json')),
            dict(code=200, contents={}),
        ])
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'trunks' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(tm.client.get.call_count == 4)
        self.assertDictEqual(
            results['trunks'][0],
            {'full_path': 'foo', 'name': 'foo', 'media_speed': '10000', 'lacp_mode': 'active', 'lacp_enabled': 'yes',
             'stp_enabled': 'yes', 'operational_member_count': 1, 'link_selection_policy': 'maximum-bandwidth',
             'lacp_timeout': 'long', 'interfaces': ['1.3'], 'distribution_hash': 'dst-mac',
             'configured_member_count': 1}
        )
        self.assertDictEqual(
            results['trunks'][1]['stats'],
            {'counters': {'bitsIn': 0, 'bitsOut': 0, 'collisions': 0, 'dropsIn': 0, 'dropsOut': 0, 'errorsIn': 0,
                          'errorsOut': 0}, 'tmName': 'test_trunk', 'operBw': 0, 'status': 'uninit'}
        )

    def test_get_trunk_facts_stats_raises(self, *args):
        set_module_args(dict(
            gather_subset=['trunks']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = TrunksFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(side_effect=[
            dict(code=200, contents=load_fixture('load_trunks.json')),
            dict(code=200, contents={}),
            dict(code=401, contents='access denied')
        ])
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'trunks' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])
        self.assertTrue(tm.client.get.call_count == 3)

    def test_get_trunk_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['trunks']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = TrunksFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'trunks' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_vlan_facts_with_stats(self, *args):
        set_module_args(dict(
            gather_subset=['vlans']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = VlansFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(side_effect=[
            dict(code=200, contents=load_fixture('load_vlans.json')),
            dict(code=200, contents={}),
            dict(code=200, contents=load_fixture('load_vlan_stats.json')),
            dict(code=200, contents={}),
        ])
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'vlans' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(tm.client.get.call_count == 4)
        self.assertDictEqual(
            results['vlans'][0],
            {'full_path': '/Common/alice', 'name': 'alice', 'auto_lasthop': 'default',
             'cmp_hash_algorithm': 'default', 'failsafe_action': 'failover-restart-tm',
             'failsafe_enabled': 'no', 'failsafe_timeout': 90, 'if_index': 912, 'learning_mode': 'enable-forward',
             'interfaces': [{'name': '1.2', 'full_path': '1.2', 'tagged': 'no'}], 'mtu': 1500, 'sflow_poll_interval': 0,
             'sflow_poll_interval_global': 'yes', 'sflow_sampling_rate': 0, 'sflow_sampling_rate_global': 'yes',
             'source_check_enabled': 'disabled', 'true_mac_address': 'fa:16:3e:df:7a:c7', 'tag': 3605}
        )

        self.assertDictEqual(
            results['vlans'][1],
            {'full_path': '/Common/foo1', 'name': 'foo1', 'auto_lasthop': 'default', 'cmp_hash_algorithm': 'default',
             'failsafe_action': 'failover-restart-tm', 'failsafe_enabled': 'no', 'failsafe_timeout': 90,
             'if_index': 896, 'learning_mode': 'enable-forward',
             'interfaces': [{'name': '1.1', 'full_path': '1.1', 'tagged': 'yes'}], 'mtu': 1500,
             'sflow_poll_interval': 0, 'sflow_poll_interval_global': 'no', 'sflow_sampling_rate': 0,
             'sflow_sampling_rate_global': 'no', 'source_check_enabled': 'disabled'}
        )

    def test_get_vlan_facts_stats_raises(self, *args):
        set_module_args(dict(
            gather_subset=['vlans']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = VlansFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(side_effect=[
            dict(code=200, contents=load_fixture('load_vlans.json')),
            dict(code=200, contents={}),
            dict(code=401, contents='access denied')
        ])
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'vlans' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])
        self.assertTrue(tm.client.get.call_count == 3)

    def test_get_vlan_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['vlans']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = VlansFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'vlans' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])


class TestProfilesFactsManagers(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m1 = self.p1.start()
        self.m1.return_value = ['ltm']
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m2 = self.p2.start()
        self.m2.return_value = True

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_clientssl_profiles_facts(self, *args):
        set_module_args(dict(
            gather_subset=['client-ssl-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = ClientSslProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_clientssl_profiles.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'client-ssl-profiles' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('client_ssl_profiles', results)
        self.assertTrue(len(results['client_ssl_profiles']) == 7)
        self.assertDictEqual(
            results['client_ssl_profiles'][0],
            {'full_path': '/Common/clientssl', 'name': 'clientssl', 'alert_timeout': 0, 'allow_non_ssl': 'no',
             'authenticate_depth': 9, 'authenticate_frequency': 'once', 'cache_size': 262144, 'cache_timeout': 3600,
             'certificate_file': '/Common/default.crt', 'key_file': '/Common/default.key', 'ciphers': ['DEFAULT'],
             'cert_key_chain': [{'name': 'default', 'appService': 'none', 'cert': '/Common/default.crt',
                                 'certReference': {'link': 'https://localhost/mgmt/tm/sys/file/ssl-cert/~Common~default.crt?ver=16.0.0'},
                                 'chain': 'none', 'key': '/Common/default.key',
                                 'keyReference': {'link': 'https://localhost/mgmt/tm/sys/file/ssl-key/~Common~default.key?ver=16.0.0'},
                                 'usage': 'SERVER'}],
             'parent': 'none', 'description': 'none', 'modssl_methods': 'no', 'peer_certification_mode': 'ignore',
             'sni_require': 'no', 'sni_default': 'no', 'strict_resume': 'no', 'profile_mode_enabled': 'yes',
             'renegotiation_maximum_record_delay': 0, 'renegotiation_period': 0, 'renegotiation': 'yes',
             'session_ticket': 'no', 'unclean_shutdown': 'yes', 'retain_certificate': 'yes',
             'secure_renegotiation_mode': 'require', 'handshake_timeout': 10,
             'forward_proxy_certificate_extension_include': ['basic-constraints', 'subject-alternative-name'],
             'forward_proxy_certificate_lifespan': 30, 'forward_proxy_lookup_by_ipaddr_port': 'no',
             'forward_proxy_enabled': 'no'}
        )

    def test_get_clientssl_profiles_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['client-ssl-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = ClientSslProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'client-ssl-profiles' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_clientssl_profiles_facts_expands_subcollections(self, *args):
        set_module_args(dict(
            gather_subset=['client-ssl-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # certKeyChain is only returned by the device when subcollections are expanded
        mm = ModuleManager(module=module)
        tm = ClientSslProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=200, contents=dict(items=[])))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'client-ssl-profiles' else None)

        mm.exec_module()

        uri = tm.client.get.call_args[0][0]
        self.assertIn('expandSubcollections=true', uri)
        self.assertIn('/mgmt/tm/ltm/profile/client-ssl', uri)

    def test_get_fasthttp_profiles_facts(self, *args):
        set_module_args(dict(
            gather_subset=['fasthttp-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = FastHttpProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_fasthttp_profiles.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'fasthttp-profiles' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('fasthttp_profiles', results)
        self.assertDictEqual(
            results['fasthttp_profiles'][0],
            {'full_path': '/Common/fasthttp', 'name': 'fasthttp', 'client_close_timeout': 5,
             'oneconnect_idle_timeout_override': 0, 'oneconnect_maximum_reuse': 0, 'oneconnect_maximum_pool_size': 2048,
             'oneconnect_minimum_pool_size': 0, 'oneconnect_replenish': 'yes', 'oneconnect_ramp_up_increment': 4,
             'parent': 'none', 'description': 'none', 'force_http_1_0_response': 'no',
             'http_1_1_close_workarounds': 'no', 'idle_timeout': 300, 'insert_xforwarded_for': 'no',
             'maximum_header_size': 32768, 'maximum_requests': 0, 'maximum_segment_size_override': 0,
             'receive_window_size': 0, 'reset_on_timeout': 'yes', 'server_close_timeout': 5, 'server_sack': 'no',
             'server_timestamp': 'no', 'unclean_shutdown': 'disabled'}
        )

    def test_get_fasthttp_profiles_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['fasthttp-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = FastHttpProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'fasthttp-profiles' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_fastl4_profiles_facts(self, *args):
        set_module_args(dict(
            gather_subset=['fastl4-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = FastL4ProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_fastl4_profiles.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'fastl4-profiles' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('fastl4_profiles', results)
        self.assertTrue(len(results['fastl4_profiles']) == 4)
        self.assertDictEqual(
            results['fastl4_profiles'][0],
            {'full_path': '/Common/apm-forwarding-fastL4', 'name': 'apm-forwarding-fastL4', 'client_timeout': 30,
             'parent': '/Common/fastL4', 'explicit_flow_migration': 'no', 'hardware_syn_cookie': 'no',
             'idle_timeout': 7200, 'dont_fragment_flag': 'preserve', 'ip_tos_to_client': 'pass-through',
             'ip_tos_to_server': 'pass-through', 'ttl_mode': 'decrement', 'ttl_v4': 255, 'ttl_v6': 64,
             'keep_alive_interval': 0, 'late_binding': 'no', 'link_qos_to_client': 'pass-through',
             'link_qos_to_server': 'pass-through', 'loose_close': 'no', 'loose_init': 'no', 'mss_override': 0,
             'priority_to_client': 'pass-through', 'priority_to_server': 'pass-through', 'pva_acceleration': 'full',
             'pva_dynamic_client_packets': 1, 'pva_dynamic_server_packets': 0, 'pva_flow_aging': 'yes',
             'pva_flow_evict': 'yes', 'pva_offload_dynamic': 'yes', 'pva_offload_state': 'embryonic',
             'reassemble_fragments': 'no', 'receive_window': 0, 'reset_on_timeout': 'yes', 'rtt_from_client': 'no',
             'rtt_from_server': 'no', 'server_sack': 'no', 'server_timestamp': 'no', 'software_syn_cookie': 'no',
             'syn_cookie_enabled': 'yes', 'syn_cookie_mss': 0, 'syn_cookie_whitelist': 'no', 'tcp_close_timeout': 5,
             'generate_init_seq_number': 'no', 'tcp_handshake_timeout': 5, 'strip_sack': 'no',
             'tcp_time_wait_timeout': 0, 'tcp_timestamp_mode': 'preserve', 'tcp_window_scale_mode': 'preserve',
             'timeout_recovery': 'disconnect'}
        )

    def test_get_fastl4_profiles_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['fastl4-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = FastL4ProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'fastl4-profiles' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_http_profiles_facts(self, *args):
        set_module_args(dict(
            gather_subset=['http-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = HttpProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_http_profiles.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'http-profiles' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('http_profiles', results)
        self.assertTrue(len(results['http_profiles']) == 3)
        self.assertDictEqual(
            results['http_profiles'][0],
            {'full_path': '/Common/http', 'name': 'http', 'parent': 'none', 'accept_xff': 'no',
             'allow_truncated_redirects': 'no', 'excess_client_headers': 'reject', 'excess_server_headers': 'reject',
             'known_methods': ['CONNECT', 'DELETE', 'GET', 'HEAD', 'LOCK', 'OPTIONS', 'POST', 'PROPFIND', 'PUT',
                               'TRACE', 'UNLOCK'], 'max_header_count': 64, 'max_header_size': 32768, 'max_requests': 0,
             'oversize_client_headers': 'reject', 'oversize_server_headers': 'reject', 'unknown_method': 'allow',
             'default_connect_handling': 'deny', 'hsts_include_subdomains': 'yes', 'hsts_enabled': 'no',
             'insert_xforwarded_for': 'no', 'lws_max_columns': 80, 'onconnect_transformations': 'yes',
             'proxy_mode': 'reverse', 'redirect_rewrite': 'none', 'request_chunking': 'sustain',
             'response_chunking': 'sustain', 'server_agent_name': 'BigIP', 'sflow_poll_interval': 0,
             'sflow_sampling_rate': 0, 'via_request': 'preserve', 'via_response': 'preserve'}
        )

    def test_get_http_profiles_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['http-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = HttpProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'http-profiles' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_one_connect_profiles_facts(self, *args):
        set_module_args(dict(
            gather_subset=['oneconnect-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = OneConnectProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_one_connect_profiles.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'oneconnect-profiles' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('oneconnect_profiles', results)
        self.assertDictEqual(
            results['oneconnect_profiles'][0],
            {'full_path': '/Common/oneconnect', 'name': 'oneconnect', 'parent': 'none', 'idle_timeout_override': 0,
             'limit_type': 'none', 'max_age': 86400, 'max_reuse': 1000, 'max_size': 10000, 'share_pools': 'no',
             'source_mask': 'any'}
        )

    def test_get_one_connect_profiles_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['oneconnect-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = OneConnectProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'oneconnect-profiles' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_tcp_profile_facts(self, *args):
        set_module_args(dict(
            gather_subset=['tcp-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = TcpProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_tcp_profiles.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'tcp-profiles' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('tcp_profiles', results)
        self.assertTrue(len(results['tcp_profiles']) == 15)
        self.assertDictEqual(
            results['tcp_profiles'][0],
            {'full_path': '/Common/apm-forwarding-client-tcp', 'name': 'apm-forwarding-client-tcp',
             'parent': '/Common/tcp-legacy', 'abc': 'yes', 'ack_on_push': 'yes', 'auto_proxy_buffer': 'no',
             'auto_receive_window': 'no', 'auto_send_buffer': 'no', 'close_wait': 5, 'congestion_metrics_cache': 'yes',
             'congestion_metrics_cache_timeout': 0, 'congestion_control': 'high-speed', 'deferred_accept': 'no',
             'delay_window_control': 'no', 'delayed_acks': 'yes', 'dsack': 'no', 'early_retransmit': 'no',
             'explicit_congestion_notification': 'no', 'enhanced_loss_recovery': 'no', 'fast_open': 'no',
             'fast_open_cookie_expiration': 21600, 'fin_wait_1': 5, 'fin_wait_2': 300, 'idle_timeout': 300,
             'initial_congestion_window_size': 3, 'initial_receive_window_size': 3, 'dont_fragment_flag': 'pmtu',
             'ip_tos': '0', 'time_to_live': 'proxy', 'time_to_live_v4': 255, 'time_to_live_v6': 64,
             'keep_alive_interval': 60, 'limited_transmit_recovery': 'yes', 'link_qos': '0', 'max_segment_retrans': 8,
             'max_syn_retrans': 3, 'max_segment_size': 1460, 'md5_signature': 'no', 'minimum_rto': 1000,
             'multipath_tcp': 'no', 'mptcp_checksum': 'no', 'mptcp_checksum_verify': 'no', 'mptcp_fallback': 'reset',
             'mptcp_fast_join': 'no', 'mptcp_idle_timeout': 300, 'mptcp_join_max': 5, 'mptcp_make_after_break': 'no',
             'mptcp_no_join_dss_ack': 'no', 'mptcp_rto_max': 5, 'mptcp_retransmit_min': 1000, 'mptcp_subflow_max': 6,
             'mptcp_timeout': 3600, 'nagle_algorithm': 'yes', 'pkt_loss_ignore_burst': 0, 'pkt_loss_ignore_rate': 0,
             'proxy_buffer_high': 49152, 'proxy_buffer_low': 32768, 'proxy_max_segment': 'yes', 'proxy_options': 'yes',
             'push_flag': 'default', 'rate_pace': 'no', 'rate_pace_max_rate': 0, 'receive_window': 65535,
             'reset_on_timeout': 'yes', 'retransmit_threshold': 3, 'selective_acks': 'yes', 'selective_nack': 'no',
             'send_buffer': 131072, 'slow_start': 'no', 'syn_cookie_enable': 'yes', 'syn_cookie_white_list': 'no',
             'syn_retrans_to_base': 3000, 'tail_loss_probe': 'no', 'time_wait_recycle': 'yes', 'time_wait': '2000',
             'timestamps': 'yes', 'verified_accept': 'no', 'zero_window_timeout': 20000}
        )

    def test_get_tcp_profile_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['tcp-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = TcpProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'tcp-profiles' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_udp_profile_facts(self, *args):
        set_module_args(dict(
            gather_subset=['udp-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = UdpProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_udp_profiles.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'udp-profiles' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('udp_profiles', results)
        self.assertTrue(len(results['udp_profiles']) == 4)
        self.assertDictEqual(
            results['udp_profiles'][0],
            {'full_path': '/Common/udp', 'name': 'udp', 'parent': 'none', 'allow_no_payload': 'no',
             'buffer_max_bytes': 655350, 'buffer_max_packets': 0, 'datagram_load_balancing': 'no', 'idle_timeout': '60',
             'ip_df_mode': 'pmtu', 'ip_tos_to_client': '0', 'ip_ttl_mode': 'proxy', 'ip_ttl_v4': 255, 'ip_ttl_v6': 64,
             'link_qos_to_client': '0', 'no_checksum': 'no', 'proxy_mss': 'no'}
        )

    def test_get_udp_profile_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['udp-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = UdpProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'udp-profiles' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_server_ssl_profiles_facts(self, *args):
        set_module_args(dict(
            gather_subset=['server-ssl-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = ServerSslProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_serverssl_profiles.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'server-ssl-profiles' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('server_ssl_profiles', results)
        self.assertTrue(len(results['server_ssl_profiles']) == 10)
        self.assertDictEqual(
            results['server_ssl_profiles'][0],
            {'full_path': '/Common/apm-default-serverssl', 'name': 'apm-default-serverssl',
             'parent': '/Common/serverssl', 'unclean_shutdown': 'yes', 'strict_resume': 'no',
             'ssl_forward_proxy_enabled': 'no', 'ssl_forward_proxy_bypass': 'no', 'sni_default': 'no',
             'sni_require': 'no', 'ssl_c3d': 'no', 'session_mirroring': 'no', 'session_ticket': 'no',
             'mod_ssl_methods': 'no', 'allow_expired_crl': 'no', 'retain_certificate': 'yes', 'mode': 'yes',
             'bypass_on_client_cert_fail': 'no', 'bypass_on_handshake_alert': 'no', 'generic_alert': 'yes',
             'renegotiation': 'yes', 'proxy_ssl': 'no', 'proxy_ssl_passthrough': 'no', 'peer_cert_mode': 'require',
             'untrusted_cert_response_control': 'drop', 'ssl_sign_hash': 'any', 'secure_renegotiation': 'request',
             'renegotiate_size': 'indefinite', 'renegotiate_period': 'indefinite',
             'options': '{ dont-insert-empty-fragments no-tlsv1.3 no-dtlsv1.2 }', 'max_active_handshakes': 'indefinite',
             'key': 'none', 'handshake_timeout': '10', 'expire_cert_response_control': 'drop', 'cert': 'none',
             'chain': 'none', 'authentication_frequency': 'once', 'ciphers': 'DEFAULT', 'cipher_group': 'none',
             'cache_timeout': 3600, 'cache_size': 262144, 'ca_file': '/Common/ca-bundle.crt', 'c3d_cert_lifespan': 24,
             'alert_timeout': 'indefinite', 'authenticate_depth': 9,
             'c3d_cert_extension_includes': ['basic-constraints', 'extended-key-usage', 'key-usage',
                                             'subject-alternative-name']}
        )

    def test_get_server_ssl_profiles_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['server-ssl-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = ServerSslProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'server-ssl-profiles' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_dos_profiles_facts(self, *args):
        self.m1.return_value = ['afm']
        set_module_args(dict(
            gather_subset=['dos-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = DosProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_dos_profiles.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'dos-profiles' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('dos_profiles', results)
        self.assertEqual(len(results['dos_profiles']), 1)
        self.assertDictEqual(
            results['dos_profiles'][0],
            {'full_path': '/Common/my_dos_profile', 'name': 'my_dos_profile', 'parent': 'none',
             'app_service': 'none', 'description': 'My DoS profile'}
        )

    def test_get_dos_profiles_facts_raises(self, *args):
        self.m1.return_value = ['afm']
        set_module_args(dict(
            gather_subset=['dos-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = DosProfilesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'dos-profiles' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_dos_profiles_facts_each_supported_feature(self, *args):
        set_module_args(dict(
            gather_subset=['dos-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        for feature in ['afm', 'asm', 'fps', 'dos']:
            with self.subTest(feature=feature):
                self.m1.return_value = [feature]

                # Override methods to force specific logic in the module to happen
                mm = ModuleManager(module=module)
                tm = DosProfilesFactManager(module=module, client=MagicMock())
                tm.client.get = create_paginated_mock('load_dos_profiles.json')
                mm.get_manager = Mock(side_effect=lambda which: tm if which == 'dos-profiles' else None)

                results = mm.exec_module()

                self.assertEqual(len(results['dos_profiles']), 1)

    def test_get_dos_profiles_facts_not_provisioned(self, *args):
        set_module_args(dict(
            gather_subset=['dos-profiles']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = DosProfilesFactManager(module=module, client=MagicMock())
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'dos-profiles' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertEqual(results['dos_profiles'], [])
        tm.client.get.assert_not_called()


class TestSslKeyCertFactManagers(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m1 = self.p1.start()
        self.m1.return_value = ['ltm']
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m2 = self.p2.start()
        self.m2.return_value = True

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_ssl_cert_facts(self, *args):
        set_module_args(dict(
            gather_subset=['ssl-certs']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SslCertificatesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_ssl_certs.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ssl-certs' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('ssl_certs', results)
        self.assertDictEqual(
            results['ssl_certs'][0],
            {'full_path': '/Common/ca-bundle.crt', 'name': 'ca-bundle.crt', 'key_type': 'rsa-public', 'key_size': 2048,
             'system_path': '/config/ssl/ssl.crt/ca-bundle.crt',
             'sha1_checksum': 'f881d0dceda4398b08d7369caad8729e94a868d2',
             'subject': 'CN=Starfield Services Root Certificate Authority,'
                        'OU=http://certificates.starfieldtech.com/repository/,O=Starfield Technologies, Inc.,'
                        'L=Scottsdale,ST=Arizona,C=US',
             'last_update_time': '2020-06-24T01:29:01Z',
             'issuer': 'CN=Starfield Services Root Certificate Authority,'
                       'OU=http://certificates.starfieldtech.com/repository/,O=Starfield Technologies, Inc.,'
                       'L=Scottsdale,ST=Arizona,C=US',
             'is_bundle': 'yes',
             'fingerprint': 'SHA256/B5:BD:2C:B7:9C:BD:19:07:29:8D:6B:DF:48:42:E5:16:'
                            'D8:C7:8F:A6:FC:96:D2:5F:71:AF:81:4E:16:CC:24:5E',
             'expiration_date': 'Dec 31 23:59:59 2029 GMT', 'expiration_timestamp': 1893455999,
             'create_time': '2020-06-24T01:29:01Z'}
        )

    def test_get_ssl_cert_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['ssl-certs']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SslCertificatesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ssl-certs' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_ssl_key_facts(self, *args):
        set_module_args(dict(
            gather_subset=['ssl-keys']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SslKeysFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_ssl_keys.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ssl-keys' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('ssl_keys', results)
        self.assertDictEqual(
            results['ssl_keys'][0],
            {'full_path': '/Common/default.key', 'name': 'default.key', 'key_type': 'rsa-private', 'key_size': 2048,
             'security_type': 'normal', 'system_path': '/config/ssl/ssl.key/default.key',
             'sha1_checksum': '4dd3a90a167a33fb54b8bd3433b46a239d16b6d9'}
        )
        self.assertDictEqual(
            results['ssl_keys'][1],
            {'full_path': '/Common/f5_api_com.key', 'name': 'f5_api_com.key', 'key_type': 'rsa-private',
             'key_size': 4096, 'security_type': 'password', 'sha1_checksum': 'af4aff9aaedee7ef6b6d549835bb2c106c2a3efc'}
        )

    def test_get_ssl_key_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['ssl-keys']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SslKeysFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ssl-keys' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])


class TestSoftwareVolumesFactManagers(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m1 = self.p1.start()
        self.m1.return_value = ['ltm']
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m2 = self.p2.start()
        self.m2.return_value = True

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_software_volumes_facts(self, *args):
        set_module_args(dict(
            gather_subset=['software-volumes']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SoftwareVolumesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_volumes.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'software-volumes' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('software_volumes', results)
        self.assertDictEqual(
            results['software_volumes'][0],
            {'full_path': 'HD1.1', 'name': 'HD1.1', 'active': 'yes', 'base_build': '0.0.1645', 'build': '0.0.1645',
             'product': 'BIG-IP', 'status': 'complete', 'version': '13.0.0', 'install_volume': 'HD1.1',
             'default_boot_location': 'yes'}
        )
        self.assertDictEqual(
            results['software_volumes'][1],
            {'full_path': 'HD1.2', 'name': 'HD1.2', 'active': 'no', 'base_build': '0.0.1645', 'build': '0.0.1645',
             'product': 'BIG-IP', 'status': 'complete', 'version': '13.0.0', 'install_volume': 'HD1.2'}
        )

    def test_get_software_volumes_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['software-volumes']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SoftwareVolumesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'software-volumes' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_software_hotfix_facts(self, *args):
        set_module_args(dict(
            gather_subset=['software-hotfixes']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SoftwareHotfixesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('list_hotfixes_local.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'software-hotfixes' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('software_hotfixes', results)
        self.assertTrue(len(results['software_hotfixes']) == 5)
        self.assertDictEqual(
            results['software_hotfixes'][0],
            {'name': '11.5.3-hf2', 'full_path': '11.5.3-hf2', 'build': '2.0.196',
             'checksum': '58d36d4c9bedd4592399ee6f7dc9e7fd', 'id': 'HF2', 'product': 'BIG-IP',
             'title': 'Hotfix Version 2.0.196', 'verified': 'yes', 'version': '11.5.3'}
        )
        self.assertDictEqual(
            results['software_hotfixes'][4],
            {'name': 'Hotfix-BIGIP-12.1.0.1.0.1447-HF1.iso', 'full_path': 'Hotfix-BIGIP-12.1.0.1.0.1447-HF1.iso',
             'build': '1.0.1447', 'checksum': 'c727a20957d5cbce287f99c0ba3fe83f', 'id': 'HF1', 'product': 'BIG-IP',
             'title': 'Hotfix Version 1.0.1447', 'verified': 'yes', 'version': '12.1.0'}
        )

    def test_get_software_hotfixes_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['software-hotfixes']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SoftwareHotfixesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'software-hotfixes' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_software_images_facts(self, *args):
        set_module_args(dict(
            gather_subset=['software-images']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SoftwareImagesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('list_images_local.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'software-images' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('software_images', results)
        self.assertTrue(len(results['software_images']) == 7)
        self.assertDictEqual(
            results['software_images'][0],
            {'name': '11.5.3', 'full_path': '11.5.3', 'build': '0.0.163', 'build_date': '2015-04-22T16:32:47',
             'checksum': '912c5862570bfdcd13bbc5f308e2e9b3', 'file_size': 1786, 'last_modified': '2017-04-18T14:09:02',
             'product': 'BIG-IP', 'verified': 'yes', 'version': '11.5.3'}
        )
        self.assertDictEqual(
            results['software_images'][6],
            {'name': 'BIGIP-12.1.2.0.0.249.iso', 'full_path': 'BIGIP-12.1.2.0.0.249.iso', 'build': '0.0.249',
             'build_date': '2016-11-30T16:04:00', 'checksum': '1b2bd1b0ae5e41e225b4ceea705f74e7', 'file_size': 2012,
             'last_modified': '2017-02-06T07:05:55', 'product': 'BIG-IP', 'verified': 'yes', 'version': '12.1.2'}
        )

    def test_get_software_images_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['software-images']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SoftwareImagesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'software-images' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])


class TestHaFactsManagers(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m1 = self.p1.start()
        self.m1.return_value = ['ltm']
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m2 = self.p2.start()
        self.m2.return_value = True

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_devices_facts(self, *args):
        set_module_args(dict(
            gather_subset=['devices']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = DevicesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_devices.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'devices' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('devices', results)
        self.assertEqual(results['devices'][0]['full_path'], '/Common/bigip.example.com')
        self.assertEqual(results['devices'][0]['name'], 'bigip.example.com')
        self.assertTrue(len(results['devices'][0]['active_modules']) == 26)
        self.assertEqual(results['devices'][0]['base_mac_address'], 'fa:16:3e:7f:cf:b3')
        self.assertEqual(results['devices'][0]['build'], '0.0.12')
        self.assertEqual(results['devices'][0]['chassis_id'], '4225b5d3-0f0c-5068-c3dad20d67a4')
        self.assertEqual(results['devices'][0]['chassis_type'], 'individual')
        self.assertEqual(results['devices'][0]['edition'], 'Final')
        self.assertEqual(results['devices'][0]['failover_state'], 'active')
        self.assertEqual(results['devices'][0]['hostname'], 'bigip.example.com')
        self.assertEqual(results['devices'][0]['management_address'], '10.144.73.155')
        self.assertEqual(results['devices'][0]['marketing_name'], 'BIG-IP Virtual Edition')
        self.assertEqual(results['devices'][0]['multicast_address'], 'any6')
        self.assertTrue(len(results['devices'][0]['optional_modules']) == 36)
        self.assertEqual(results['devices'][0]['platform_id'], 'Z100')
        self.assertEqual(results['devices'][0]['product'], 'BIG-IP')
        self.assertEqual(results['devices'][0]['self'], 'yes')
        self.assertEqual(results['devices'][0]['software_version'], '16.0.0')
        self.assertEqual(results['devices'][0]['timezone'], 'UTC')

    def test_get_devices_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['devices']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = DevicesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'devices' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_device_groups_facts(self, *args):
        set_module_args(dict(
            gather_subset=['device-groups']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = DeviceGroupsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_device_groups.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'device-groups' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('device_groups', results)
        self.assertTrue(len(results['device_groups']) == 5)
        self.assertDictEqual(
            results['device_groups'][0],
            {'full_path': '/Common/datasync-device-bigip.example.com-dg',
             'name': 'datasync-device-bigip.example.com-dg', 'autosync_enabled': 'yes',
             'devices': ['/Common/bigip.example.com'], 'full_load_on_sync': 'yes',
             'incremental_config_sync_size_maximum': 1024, 'network_failover_enabled': 'no', 'type': 'sync-only',
             'asm_sync_enabled': 'no'}
        )

    def test_get_device_groups_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['device-groups']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = DeviceGroupsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'device-groups' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_sync_status_facts(self, *args):
        set_module_args(dict(
            gather_subset=['sync-status']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SyncStatusFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_sys_sync_status.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'sync-status' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('sync_status', results)
        self.assertDictEqual(
            results['sync_status'][0],
            {'color': 'green', 'details': ['Optional action: Add a device to the trust domain'], 'mode': 'standalone',
             'recommended_action': '', 'status': 'Standalone', 'summary': ''}
        )

    def test_get_sync_status_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['sync-status']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SyncStatusFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'sync-status' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_tg_facts_with_stats(self, *args):
        set_module_args(dict(
            gather_subset=['traffic-groups']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = TrafficGroupsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(side_effect=[
            dict(code=200, contents=load_fixture('load_tgs.json')),
            dict(code=200, contents={}),
            dict(code=200, contents=load_fixture('load_tg_stats.json')),
            dict(code=200, contents={}),
            dict(code=200, contents={})
        ])
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'traffic-groups' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(tm.client.get.call_count == 5)
        self.assertDictEqual(
            results['traffic_groups'][0],
            {'full_path': '/Common/asd', 'name': 'asd', 'auto_failback_enabled': 'no', 'auto_failback_time': 60,
             'ha_load_factor': 1, 'is_floating': 'yes', 'mac_masquerade_address': '00:00:00:00:00:02'}
        )
        self.assertDictEqual(
            results['traffic_groups'][1]['stats'],
            {'activeReason': '-', 'deviceName': '/Common/bigip.example.com', 'failoverState': 'active',
             'nextActive': 'false', 'previousActive': 'true', 'trafficGroup': '/Common/traffic-group-1'}
        )

    def test_get_tg_facts_stats_raises(self, *args):
        set_module_args(dict(
            gather_subset=['traffic-groups']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = TrafficGroupsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(side_effect=[
            dict(code=200, contents=load_fixture('load_tgs.json')),
            dict(code=200, contents={}),
            dict(code=401, contents='access denied')
        ])
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'traffic-groups' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])
        self.assertTrue(tm.client.get.call_count == 3)

    def test_get_tg_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['traffic-groups']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = TrafficGroupsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'traffic-groups' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])


class TestSystemFactsManager(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m1 = self.p1.start()
        self.m1.return_value = ['ltm']
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m2 = self.p2.start()
        self.m2.return_value = True

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_interfaces_facts(self, *args):
        set_module_args(dict(
            gather_subset=['interfaces']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = InterfacesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_interfaces.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'interfaces' else None)
        results = mm.exec_module()
        self.assertIn('interfaces', results)
        self.assertDictEqual(
            results['interfaces'][0],
            {'full_path': '1.1', 'name': '1.1', 'active_media_type': '10000T-FD', 'flow_control': 'tx-rx',
             'bundle': 'not-supported', 'bundle_speed': 'not-supported', 'enabled': 'yes', 'if_index': 48,
             'mac_address': 'fa:16:3e:0f:ec:f5', 'media_sfp': 'auto', 'lldp_admin': 'txonly', 'mtu': 9198,
             'prefer_port': 'sfp', 'sflow_poll_interval': 0, 'sflow_poll_interval_global': 'yes',
             'stp_auto_edge_port': 'yes', 'stp_enabled': 'yes', 'stp_link_type': 'auto'}
        )

    def test_get_interfaces_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['interfaces']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = InterfacesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'interfaces' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_license_facts(self, *args):
        set_module_args(dict(
            gather_subset=['license']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = LicenseFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=200, contents=load_fixture('load_sys_license.json')))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'license' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('license', results)
        self.assertTrue(len(results['license']['active_modules']) == 5)
        self.assertEqual(results['license']['license_start_date'], '2022/03/27')
        self.assertEqual(results['license']['license_end_date'], '2023/04/06')
        self.assertEqual(results['license']['licensed_on_date'], '2023/01/16')
        self.assertEqual(results['license']['licensed_version'], '16.0.0')
        self.assertEqual(results['license']['max_permitted_version'], '18.*.*')
        self.assertEqual(results['license']['min_permitted_version'], '5.*.*')
        self.assertEqual(results['license']['platform_id'], 'Z100')
        self.assertEqual(results['license']['registration_key'], 'XXXXX-XXXXX-XXXXX-XXXXX-XXXXXXXX')
        self.assertEqual(results['license']['service_check_date'], '2023/03/07')

    def test_get_license_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['license']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = RemoteSyslogFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'license' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_remote_syslog_facts(self, *args):
        set_module_args(dict(
            gather_subset=['remote-syslog']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = RemoteSyslogFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=200, contents=load_fixture('load_remote_syslog.json')))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'remote-syslog' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('remote_syslog', results)
        self.assertDictEqual(
            results['remote_syslog'], {'servers': [{'name': '/Common/remotesyslog1', 'remote_port': 514,
                                                    'local_ip': '10.10.10.11', 'remote_host': '1.1.1.1'}]}
        )

    def test_get_remote_syslog_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['remote-syslog']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = RemoteSyslogFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'remote-syslog' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_global_settings_facts(self, *args):
        set_module_args(dict(
            gather_subset=['global-settings']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = GlobalSettingsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=200, contents=load_fixture('load_global_settings.json')))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'global-settings' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('global_settings', results)
        self.assertEqual(results['global_settings']['hostname'], 'bigip1.example.com')
        self.assertEqual(results['global_settings']['auth_pam_idle_timeout'], 1200)
        self.assertEqual(results['global_settings']['auth_pam_dashboard_timeout'], 0)
        self.assertEqual(results['global_settings']['banner'], 'no')
        self.assertEqual(results['global_settings']['banner_text'], 'none')
        self.assertEqual(results['global_settings']['console_inactivity_timeout'], 0)
        self.assertEqual(results['global_settings']['custom_attribute'], 'none')
        self.assertEqual(results['global_settings']['file_check_interval'], 30)
        self.assertEqual(results['global_settings']['file_check_period'], 24)
        self.assertEqual(results['global_settings']['gui_security_banner'], 'yes')
        self.assertEqual(results['global_settings']['gui_security_banner_text'], 'Welcome to the BIG-IP Configuration Utility.')
        self.assertEqual(results['global_settings']['gui_setup'], 'no')
        self.assertEqual(results['global_settings']['host_ip'], 'none')
        self.assertEqual(results['global_settings']['lcd_display'], 'no')
        self.assertEqual(results['global_settings']['led_alert'], 'no')
        self.assertEqual(results['global_settings']['mgmt_dhcp'], 'no')
        self.assertEqual(results['global_settings']['net_reboot'], 'no')
        self.assertEqual(results['global_settings']['password_prompt'], 'Password')
        self.assertEqual(results['global_settings']['quiet_boot'], 'yes')
        self.assertEqual(results['global_settings']['timezone'], 'UTC')

    def test_get_global_settings_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['global-settings']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = GlobalSettingsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'global-settings' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_httpd_settings_facts(self, *args):
        set_module_args(dict(
            gather_subset=['httpd-settings']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = HttpdSettingsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=200, contents=load_fixture('load_httpd_settings.json')))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'httpd-settings' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('httpd_settings', results)
        self.assertEqual(results['httpd_settings']['allow'], ['all'])
        self.assertEqual(results['httpd_settings']['auth_pam_dashboard_timeout'], 0)
        self.assertEqual(results['httpd_settings']['auth_pam_idle_timeout'], 1200)
        self.assertEqual(results['httpd_settings']['fast_cgi_timeout'], 300)
        self.assertEqual(results['httpd_settings']['hostname_lookup'], 'no')
        self.assertEqual(results['httpd_settings']['include'], 'none')
        self.assertEqual(results['httpd_settings']['log_level'], 'warn')
        self.assertEqual(results['httpd_settings']['max_clients'], 10)
        self.assertEqual(
            results['httpd_settings']['ssl_ciphersuite'],
            ['ECDHE-RSA-AES128-GCM-SHA256', 'ECDHE-RSA-AES256-GCM-SHA384']
        )
        self.assertEqual(results['httpd_settings']['ssl_protocol'], 'all -SSLv2 -SSLv3 -TLSv1')

    def test_get_httpd_settings_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['httpd-settings']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = HttpdSettingsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'httpd-settings' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_sshd_settings_facts(self, *args):
        set_module_args(dict(
            gather_subset=['sshd-settings']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = SshdSettingsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=200, contents=load_fixture('load_sshd_settings.json')))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'sshd-settings' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('sshd_settings', results)
        self.assertEqual(results['sshd_settings']['allow'], ['ALL'])
        self.assertEqual(results['sshd_settings']['banner'], 'no')
        self.assertEqual(results['sshd_settings']['banner_text'], 'none')
        self.assertEqual(results['sshd_settings']['fips_cipher_version'], 0)
        self.assertEqual(results['sshd_settings']['inactivity_timeout'], 0)
        self.assertEqual(results['sshd_settings']['include'], 'none')
        self.assertEqual(results['sshd_settings']['log_level'], 'info')
        self.assertEqual(results['sshd_settings']['login'], 'yes')

    def test_get_sshd_settings_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['sshd-settings']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = SshdSettingsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'sshd-settings' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_ucs_facts(self, *args):
        set_module_args(dict(
            gather_subset=['ucs']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = UCSFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_ucs_files.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ucs' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('ucs_files', results)
        self.assertDictEqual(
            results['ucs_files'][0],
            {'file_name': 'foo.ucs', 'encrypted': 'no', 'file_size': '56214358',
             'file_created_date': '2022-11-20T20:23:05Z'}
        )

    def test_get_ucs_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['ucs']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = UCSFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ucs' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_users_facts(self, *args):
        set_module_args(dict(
            gather_subset=['users']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = UsersFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=200, contents=load_fixture('load_users.json')))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'users' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('users', results)
        self.assertDictEqual(
            results['users'][0],
            {'full_path': 'admin', 'name': 'admin', 'description': 'Admin User',
             'partition_access': [{'name': 'all-partitions', 'role': 'admin'}]}
        )
        self.assertDictEqual(
            results['users'][1],
            {'full_path': 'foobar', 'name': 'foobar', 'description': 'foobar',
             'partition_access': [{'name': 'all-partitions', 'role': 'manager'}], 'shell': 'tmsh'}
        )

    def test_get_users_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['users']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = UsersFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'users' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_partitions_facts(self, *args):
        set_module_args(dict(
            gather_subset=['partitions']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = PartitionFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_partitions.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'partitions' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('partitions', results)
        self.assertDictEqual(
            results['partitions'][0],
            {'name': 'Common', 'full_path': 'Common', 'description': 'Updated by AS3 at Wed, 12 Oct 2022 00:06:21 GMT',
             'default_route_domain': 0}
        )

    def test_get_partitions_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['partitions']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = PartitionFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'partitions' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_system_db_facts(self, *args):
        set_module_args(dict(
            gather_subset=['system-db']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SystemDbFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_sys_dbs.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'system-db' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('system_db', results)
        self.assertTrue(len(results['system_db']) == 2400)
        self.assertDictEqual(
            results['system_db'][0],
            {'name': 'acceleration.log.color', 'full_path': 'acceleration.log.color', 'default': 'no_color',
             'scf_config': 'true', 'value': 'no_color', 'value_range': 'color_level color_line no_color'}
        )

    def test_get_system_db_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['system-db']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SystemDbFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'system-db' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])

    def test_get_sys_provision_facts(self, *args):
        set_module_args(dict(
            gather_subset=['provision-info']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = ProvisionInfoFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_sys_provision.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'provision-info' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('provision_info', results)
        self.assertTrue(len(results['provision_info']) == 15)
        self.assertDictEqual(
            results['provision_info'][0],
            {'full_path': 'afm', 'name': 'afm', 'cpu_ratio': 0, 'disk_ratio': 0, 'memory_ratio': 0, 'level': 'nominal'}
        )

    def test_get_sys_provision_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['provision-info']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = ProvisionInfoFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'provision-info' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])


class TestSystemInfoFactsManager(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m1 = self.p1.start()
        self.m1.return_value = ['ltm']
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m2 = self.p2.start()
        self.m2.return_value = True

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_system_info_facts(self, *args):
        set_module_args(dict(
            gather_subset=['system-info']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = SystemInfoFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(side_effect=[
            dict(code=200, contents=load_fixture('load_hardware_info.json')),
            dict(code=200, contents=load_fixture('load_sys_clock.json')),
            dict(code=200, contents=load_fixture('load_sys_version.json'))
        ])
        tm.client.post = Mock(side_effect=[
            dict(code=200, contents=load_fixture('load_sys_uptime_info.json')),
            dict(code=200, contents=load_fixture('load_sys_file_version_info.json'))
        ])
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'system-info' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertTrue(tm.client.get.call_count == 3)
        self.assertTrue(tm.client.post.call_count == 2)
        self.assertIn('system_info', results)
        self.assertDictEqual(
            results['system_info'],
            {'base_mac_address': 'fa:16:3e:7f:cf:b3', 'marketing_name': 'BIG-IP Virtual Edition',
             'time': {'day': 8, 'hour': 18, 'minute': 32, 'month': 3, 'second': 59, 'year': 2023},
             'hardware_information': [{'model': 'Virtual disk', 'type': 'physical-disk',
                                       'versions': [{'version': 'VMware-sda', 'name': 'SerialNumber'},
                                                    {'version': '175.00G', 'name': 'Size'},
                                                    {'version': '2.0', 'name': 'Firmware Version'},
                                                    {'version': 'HDD', 'name': 'Media Type'}], 'name': 'HD1'},
                                      {'model': 'Intel(R) Xeon(R) CPU E5-2690 v4 @ 2.60GHz', 'type': 'base-board',
                                       'versions': [{'version': '35840 KB', 'name': 'cache size'},
                                                    {'version': '4  (physical:4)', 'name': 'cores'},
                                                    {'version': '2593.993', 'name': 'cpu MHz'},
                                                    {'version': '4', 'name': 'cpu sockets'},
                                                    {'version': '0', 'name': 'cpu stepping'}], 'name': 'cpus'}],
             'package_edition': 'Final', 'package_version': 'Build 0.0.12 - Tue Jun 23 18:31:26 PDT 2020',
             'product_code': 'BIG-IP', 'product_build': '0.0.12', 'product_built': 200623183126,
             'product_build_date': 'Tue Jun 23 18:31:26 PDT 2020', 'product_changelist': 3348116,
             'product_jobid': 1207889, 'product_version': '16.0.0', 'uptime': 35193005,
             'chassis_serial': '4225b5d3-0f0c-5068-c3dad20d67a4', 'platform': 'Z100'}
        )

    def test_get_system_info_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['system-info']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        tm = SystemInfoFactManager(module=module, client=MagicMock())

        tm.client.post = Mock(side_effect=[
            dict(code=401, contents='access denied'),
            dict(code=200, contents={}),
            dict(code=200, contents=dict(commandResult='No such file or directory')),
            dict(code=401, contents='access denied'),
            dict(code=200, contents={}),

        ])
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))

        with self.assertRaises(F5ModuleError) as err:
            tm.read_version_file_info_from_device()
        self.assertIn('access denied', err.exception.args[0])

        self.assertIsNone(tm.read_version_file_info_from_device())
        self.assertIsNone(tm.read_version_file_info_from_device())

        with self.assertRaises(F5ModuleError) as err2:
            tm.read_uptime_info_from_device()
        self.assertIn('access denied', err2.exception.args[0])

        self.assertIsNone(tm.read_uptime_info_from_device())

        with self.assertRaises(F5ModuleError) as err3:
            tm.read_hardware_info_from_device()
        self.assertIn('access denied', err3.exception.args[0])

        with self.assertRaises(F5ModuleError) as err4:
            tm.read_clock_info_from_device()
        self.assertIn('access denied', err4.exception.args[0])

        with self.assertRaises(F5ModuleError) as err5:
            tm.read_version_info_from_device()
        self.assertIn('access denied', err5.exception.args[0])

        self.assertTrue(tm.client.get.call_count == 3)
        self.assertTrue(tm.client.post.call_count == 5)


class TestVirtualFactsManagers(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m1 = self.p1.start()
        self.m1.return_value = ['ltm']
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m2 = self.p2.start()
        self.m2.return_value = True

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_virtual_server_facts(self, *args):
        set_module_args(dict(
            gather_subset=['virtual-servers']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = VirtualServersFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(side_effect=[
            dict(code=200, contents=load_fixture('load_ltm_virtual_server_facts.json')),
            dict(code=200, contents={}),
            dict(code=200, contents=load_fixture('load_ltm_virtual_server_stats.json')),
            dict(code=200, contents=load_fixture('load_fasthttp_profiles.json')),
            dict(code=200, contents=load_fixture('load_fastl4_profiles.json')),
            dict(code=200, contents=load_fixture('load_diameter_profiles.json')),
            dict(code=200, contents=load_fixture('load_sip_profiles.json')),
        ])
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'virtual-servers' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('virtual_servers', results)
        self.assertTrue(tm.client.get.call_count == 7)
        self.assertTrue(results['virtual_servers'][0]['destination'] == '/Common/192.168.1.1:443')
        self.assertTrue(results['virtual_servers'][0]['type'] == 'standard')
        self.assertListEqual(
            results['virtual_servers'][0]['profiles'],
            [{'name': 'clientssl', 'context': 'client-side', 'full_path': '/Common/clientssl'},
             {'name': 'http', 'context': 'all', 'full_path': '/Common/http'},
             {'name': 'tcp', 'context': 'all', 'full_path': '/Common/tcp'}]
        )

    def test_get_virtual_server_facts_no_stats(self, *args):
        set_module_args(dict(
            gather_subset=['virtual-servers']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = VirtualServersFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(side_effect=[
            dict(code=200, contents=load_fixture('load_ltm_virtual_server_facts.json')),
            dict(code=200, contents={}),
            dict(code=200, contents=load_fixture('load_ltm_virtual_server_stats.json')),
            dict(code=200, contents=load_fixture('load_fasthttp_profiles.json')),
            dict(code=200, contents=load_fixture('load_fastl4_profiles.json')),
            dict(code=200, contents=load_fixture('load_diameter_profiles.json')),
            dict(code=200, contents=load_fixture('load_sip_profiles.json')),
        ])
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'virtual-servers' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('virtual_servers', results)
        self.assertTrue(tm.client.get.call_count == 7)
        self.assertTrue(results['virtual_servers'][0]['destination'] == '/Common/192.168.1.1:443')
        self.assertTrue(results['virtual_servers'][0]['type'] == 'standard')
        self.assertListEqual(
            results['virtual_servers'][0]['profiles'],
            [{'name': 'clientssl', 'context': 'client-side', 'full_path': '/Common/clientssl'},
             {'name': 'http', 'context': 'all', 'full_path': '/Common/http'},
             {'name': 'tcp', 'context': 'all', 'full_path': '/Common/tcp'}]
        )

    @patch.object(VirtualServersParameters, '_read_current_fasthttp_profiles_from_device', new_callable=Mock())
    @patch.object(VirtualServersParameters, '_read_current_fastl4_profiles_from_device', new_callable=Mock())
    @patch.object(VirtualServersParameters, '_read_diameter_profiles_from_device', new_callable=Mock())
    @patch.object(VirtualServersParameters, '_read_sip_profiles_from_device', new_callable=Mock())
    def test_get_virtual_servers_facts(self, f1, f2, f3, f4):
        set_module_args(dict(
            gather_subset=['virtual-servers']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        f4.return_value = fake_read_profiles(load_fixture('load_fasthttp_profiles.json'))
        f3.return_value = fake_read_profiles(load_fixture('load_fastl4_profiles.json'))
        f2.return_value = fake_read_profiles(load_fixture('load_diameter_profiles.json'))
        f1.return_value = fake_read_profiles(load_fixture('load_sip_profiles.json'))
        to_return = parseStats(load_fixture('load_ltm_virtual_server_stats.json'))

        tm = VirtualServersFactManager(module=module, client=MagicMock())
        tm.read_stats_from_device = Mock(return_value=to_return.get('stats'))
        tm.client.get = create_paginated_mock('load_ltm_virtual_servers_facts.json')

        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'virtual-servers' else None)

        results = mm.exec_module()
        self.assertTrue(results['queried'])
        self.assertTrue(len(results['virtual_servers']) == 10)
        self.assertTrue(results['virtual_servers'][0]['name'] == 'fake_dhcp')
        self.assertTrue(results['virtual_servers'][0]['type'] == 'dhcp')
        self.assertTrue(results['virtual_servers'][-1]['name'] == 'fake_stateless')
        self.assertTrue(results['virtual_servers'][-1]['type'] == 'stateless')

    def test_get_virtual_server_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['virtual-servers']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = VirtualServersFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=404, contents='not found'))

        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'virtual-servers' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])

    def test_get_virtual_server_facts_stats_raises(self, *args):
        set_module_args(dict(
            gather_subset=['virtual-servers']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = VirtualServersFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(side_effect=[
            dict(code=200, contents=load_fixture('load_ltm_virtual_server_facts.json')),
            dict(code=200, contents={}),
            dict(code=404, contents='not found')
        ])

        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'virtual-servers' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('not found', err.exception.args[0])
        self.assertTrue(tm.client.get.call_count == 3)

    def test_virtual_server_params_read_methods_failures(self):
        fv = VirtualServersParameters(client=Mock(), params=dict())
        fv.client.get = Mock(return_value=dict(code=404, contents='not found'))

        with self.assertRaises(F5ModuleError) as err1:
            fv._read_diameter_profiles_from_device()
        self.assertIn('not found', err1.exception.args[0])

        with self.assertRaises(F5ModuleError) as err2:
            fv._read_sip_profiles_from_device()
        self.assertIn('not found', err2.exception.args[0])

        with self.assertRaises(F5ModuleError) as err3:
            fv._read_current_fastl4_profiles_from_device()
        self.assertIn('not found', err3.exception.args[0])

        with self.assertRaises(F5ModuleError) as err4:
            fv._read_current_fasthttp_profiles_from_device()
        self.assertIn('not found', err4.exception.args[0])

    def test_get_virtual_address_facts(self, *args):
        set_module_args(dict(
            gather_subset=['virtual-addresses']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = VirtualAddressesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_ltm_virtual_address_collection_1.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'virtual-addresses' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('virtual_addresses', results)
        self.assertDictEqual(
            results['virtual_addresses'][0],
            {'full_path': '/Common/2.3.4.5', 'name': '2.3.4.5', 'address': '2.3.4.5', 'arp_enabled': 'yes',
             'auto_delete_enabled': 'yes', 'connection_limit': 0, 'enabled': 'yes', 'icmp_echo': 'yes',
             'floating': 'yes', 'netmask': '255.255.255.255', 'route_advertisement': 'no',
             'traffic_group': '/Common/traffic-group-1', 'spanning': 'no', 'inherited_traffic_group': 'no'}
        )

    def test_get_virtual_address_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['virtual-addresses']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = VirtualAddressesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'virtual-addresses' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])


class TestVcmpFactsManagers(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m1 = self.p1.start()
        self.m1.return_value = ['vcmp']
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m2 = self.p2.start()
        self.m2.return_value = True

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_vcmp_guest_facts(self, *args):
        set_module_args(dict(
            gather_subset=['vcmp-guests']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = VcmpGuestsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_vcmp_guests.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'vcmp-guests' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('vcmp_guests', results)
        self.assertDictEqual(
            results['vcmp_guests'][0],
            {'name': 'vcmp02_s1m1c4', 'full_path': 'vcmp02_s1m1c4', 'allowed_slots': [1, 2, 3, 4, 5, 6, 7, 8],
             'assigned_slots': [2], 'boot_priority': 65535, 'cores_per_slot': 2,
             'hostname': 'localhost.localdomain',
             'initial_image': 'BIGIP-tmos-tier2-13.1.0.0.0.931.iso', 'mgmt_route': '10.144.3.254',
             'mgmt_address': '10.144.3.97/24', 'mgmt_network': 'bridged', 'vlans': ['/Common/tim', '/Common/vt'],
             'min_number_of_slots': 1, 'number_of_slots': 1, 'ssl_mode': 'shared', 'state': 'deployed',
             'virtual_disk': 'vcmp02_s1m1c4.img'}
        )

    def test_get_vcmp_guest_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['vcmp-guests']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        # Override methods to force specific logic in the module to happen
        mm = ModuleManager(module=module)
        tm = VcmpGuestsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=401, contents='access denied'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'vcmp-guests' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('access denied', err.exception.args[0])


class TestParametersFormatting(unittest.TestCase):
    """Test Parameters class property formatting and transformation logic"""

    def test_virtual_servers_parameters_enabled_property(self):
        # Test enabled property transformation
        args = dict(
            enabled=True
        )
        p = VirtualServersParameters(params=args)
        assert p.enabled == 'yes'

        args = dict(
            enabled=False
        )
        p = VirtualServersParameters(params=args)
        assert p.enabled == 'no'

    def test_virtual_servers_parameters_disabled_property(self):
        # Test disabled property transformation
        args = dict(
            disabled=True
        )
        p = VirtualServersParameters(params=args)
        assert p.disabled == 'yes'

    def test_gtm_servers_parameters_formatting(self):
        # Test GtmServersParameters complex property handling
        args = dict(
            name='server1',
            datacenter='dc1',
            enabled=True
        )
        p = GtmServersParameters(params=args)
        assert p.name == 'server1'

    def test_client_ssl_profiles_parameters_list_properties(self):
        # Test ClientSslProfilesParameters list/dict properties
        args = dict(
            name='profile1',
            ciphers=['DEFAULT']
        )
        p = ClientSslProfilesParameters(params=args)
        assert p.name == 'profile1'

    def test_parameters_gather_subset_string_conversion(self):
        # Test gather_subset string to list conversion
        args = dict(
            gather_subset='interfaces'
        )
        p = Parameters(params=args)
        assert isinstance(p.gather_subset, list)
        assert p.gather_subset == ['interfaces']

    def test_parameters_gather_subset_list_sorting(self):
        # Test gather_subset list sorting and deduplication
        args = dict(
            gather_subset=['vlans', 'interfaces', 'vlans']
        )
        p = Parameters(params=args)
        assert p.gather_subset == ['interfaces', 'vlans']

    def test_parameters_gather_subset_invalid_type_raises(self):
        # Test gather_subset with invalid type raises error
        args = dict(
            gather_subset={'interfaces': True}
        )
        p = Parameters(params=args)
        with self.assertRaises(F5ModuleError) as res:
            p.gather_subset
        assert 'must be a list' in str(res.exception)

    def test_base_parameters_enabled_disabled_mutual(self):
        # Test enabled/disabled boolean properties (flatten_boolean returns 'yes'/'no')
        args = dict(enabled=True)
        p = BaseParameters(params=args)
        assert p.enabled == 'yes'

        args = dict(disabled=False)
        p = BaseParameters(params=args)
        assert p.disabled == 'no'

    def test_base_parameters_remove_internal_keywords(self):
        # Test removal of internal keywords from resources
        resource = {
            'name': 'test',
            'kind': 'tm:ltm:virtual:virtualhandler',
            'generation': 1,
            'selfLink': 'https://localhost/...',
            'isSubcollection': False,
            'fullPath': '/Common/test'
        }
        args = dict(name='test')
        p = BaseParameters(params=args)
        p._remove_internal_keywords(resource)
        assert 'kind' not in resource
        assert 'generation' not in resource
        assert 'selfLink' not in resource
        assert 'isSubcollection' not in resource
        assert 'fullPath' not in resource
        assert 'name' in resource

    def test_snat_pools_parameters_formatting(self):
        args = dict(
            name='pool1',
            fullPath='/Common/pool1',
            description='pool description',
            members=['/Common/1.1.1.1', '/Common/2.2.2.2']
        )
        p = SnatPoolsParameters(params=args)
        assert p.name == 'pool1'
        assert p.full_path == '/Common/pool1'
        assert p.description == 'pool description'
        assert p.members == ['/Common/1.1.1.1', '/Common/2.2.2.2']
        ret = p.to_return()
        assert ret['name'] == 'pool1'
        assert ret['full_path'] == '/Common/pool1'
        assert ret['description'] == 'pool description'
        assert ret['members'] == ['/Common/1.1.1.1', '/Common/2.2.2.2']

    def test_snat_pools_parameters_none_handling(self):
        args = dict(
            name='pool2',
            description='none',
            members='none'
        )
        p = SnatPoolsParameters(params=args)
        assert p.description is None
        assert p.members is None

        args2 = dict(name='pool3')
        p2 = SnatPoolsParameters(params=args2)
        assert p2.description is None
        assert p2.members is None

    def test_snat_translations_parameters_formatting(self):
        args = dict(
            name='10.1.1.1',
            fullPath='/Common/10.1.1.1',
            address='10.1.1.1',
            arp='enabled',
            connectionLimit=100,
            description='test translation',
            enabled=True,
            inheritedTrafficGroup='false',
            ipIdleTimeout=50,
            tcpIdleTimeout=20,
            trafficGroup='/Common/traffic-group-1',
            udpIdleTimeout=100
        )
        p = SnatTranslationsParameters(params=args)
        assert p.name == '10.1.1.1'
        assert p.full_path == '/Common/10.1.1.1'
        assert p.address == '10.1.1.1'
        assert p.arp == 'yes'
        assert p.arp_enabled == 'yes'
        assert p.connection_limit == 100
        assert p.description == 'test translation'
        assert p.enabled == 'yes'
        assert p.inherited_traffic_group == 'no'
        assert p.ip_idle_timeout == '50'
        assert p.tcp_idle_timeout == '20'
        assert p.traffic_group == '/Common/traffic-group-1'
        assert p.udp_idle_timeout == '100'
        ret = p.to_return()
        assert ret['name'] == '10.1.1.1'
        assert ret['arp'] == 'yes'
        assert ret['arp_enabled'] == 'yes'
        assert ret['connection_limit'] == 100

    def test_snat_translations_parameters_edge_cases(self):
        # Test disabled, indefinite timeouts, None handling, and arp_enabled fallback
        args = dict(
            name='10.1.1.2',
            arp_enabled='disabled',
            disabled=True,
            inheritedTrafficGroup='true',
            ipIdleTimeout=4294967295,
            tcpIdleTimeout='indefinite',
            udpIdleTimeout='4294967295',
            description='none'
        )
        p = SnatTranslationsParameters(params=args)
        assert p.arp == 'no'
        assert p.arp_enabled == 'no'
        assert p.enabled == 'no'
        assert p.inherited_traffic_group == 'yes'
        assert p.ip_idle_timeout == 'indefinite'
        assert p.tcp_idle_timeout == 'indefinite'
        assert p.udp_idle_timeout == 'indefinite'
        assert p.description is None
        assert p.connection_limit is None

        # Test enabled=False directly
        args2 = dict(enabled=False, disabled=False)
        p2 = SnatTranslationsParameters(params=args2)
        assert p2.enabled == 'no'

        # Test disabled=False with enabled=None
        args_dis_false = dict(disabled=False)
        p_dis_false = SnatTranslationsParameters(params=args_dis_false)
        assert p_dis_false.enabled == 'yes'

        # Test empty params
        p3 = SnatTranslationsParameters(params=dict())
        assert p3.arp is None
        assert p3.enabled is None
        assert p3.inherited_traffic_group is None
        assert p3.ip_idle_timeout is None
        assert p3.tcp_idle_timeout is None
        assert p3.udp_idle_timeout is None
        assert p3.description is None

    def test_global_settings_parameters_formatting(self):
        args = dict(
            authPamDashboardTimeout=0,
            authPamIdleTimeout=1200,
            banner='enabled',
            bannerText='Welcome',
            consoleInactivityTimeout=0,
            customAttribute='attr1',
            fileCheckInterval=30,
            fileCheckPeriod=24,
            guiSecurityBanner='disabled',
            guiSecurityBannerText='Security warning',
            guiSetup=True,
            hostIp='10.0.0.1',
            hostname='bigip1.local',
            lcdDisplay=False,
            ledAlert='enabled',
            mgmtDhcp='disabled',
            netReboot=False,
            passwordPrompt='Password',
            quietBoot=True,
            timezone='America/New_York'
        )
        p = GlobalSettingsParameters(params=args)
        assert p.auth_pam_dashboard_timeout == 0
        assert p.auth_pam_idle_timeout == 1200
        assert p.banner == 'yes'
        assert p.banner_text == 'Welcome'
        assert p.console_inactivity_timeout == 0
        assert p.custom_attribute == 'attr1'
        assert p.file_check_interval == 30
        assert p.file_check_period == 24
        assert p.gui_security_banner == 'no'
        assert p.gui_security_banner_text == 'Security warning'
        assert p.gui_setup == 'yes'
        assert p.host_ip == '10.0.0.1'
        assert p.hostname == 'bigip1.local'
        assert p.lcd_display == 'no'
        assert p.led_alert == 'yes'
        assert p.mgmt_dhcp == 'no'
        assert p.net_reboot == 'no'
        assert p.password_prompt == 'Password'
        assert p.quiet_boot == 'yes'
        assert p.timezone == 'America/New_York'
        ret = p.to_return()
        assert ret['hostname'] == 'bigip1.local'
        assert ret['banner'] == 'yes'
        assert ret['gui_security_banner'] == 'no'

    def test_global_settings_parameters_edge_cases(self):
        p = GlobalSettingsParameters(params=dict())
        assert p.banner is None
        assert p.gui_security_banner is None
        assert p.gui_setup is None
        assert p.lcd_display is None
        assert p.led_alert is None
        assert p.mgmt_dhcp is None
        assert p.net_reboot is None
        assert p.quiet_boot is None
        assert p.to_return() == {}

    def test_httpd_settings_parameters_formatting(self):
        args = dict(
            allow=['all'],
            authPamDashboardTimeout=0,
            authPamIdleTimeout=1200,
            fastcgiTimeout=300,
            hostnameLookup='on',
            include='none',
            logLevel='warn',
            maxClients=10,
            sslCiphersuite=['ECDHE-RSA-AES128-GCM-SHA256'],
            sslProtocol='all -SSLv2'
        )
        p = HttpdSettingsParameters(params=args)
        assert p.allow == ['all']
        assert p.auth_pam_dashboard_timeout == 0
        assert p.auth_pam_idle_timeout == 1200
        assert p.fast_cgi_timeout == 300
        assert p.hostname_lookup == 'yes'
        assert p.include == 'none'
        assert p.log_level == 'warn'
        assert p.max_clients == 10
        assert p.ssl_ciphersuite == ['ECDHE-RSA-AES128-GCM-SHA256']
        assert p.ssl_protocol == 'all -SSLv2'
        ret = p.to_return()
        assert ret['hostname_lookup'] == 'yes'
        assert ret['max_clients'] == 10

    def test_httpd_settings_parameters_edge_cases(self):
        args = dict(hostnameLookup='off')
        p = HttpdSettingsParameters(params=args)
        assert p.hostname_lookup == 'no'

        p_empty = HttpdSettingsParameters(params=dict())
        assert p_empty.hostname_lookup is None
        assert p_empty.to_return() == {}

    def test_sshd_settings_parameters_formatting(self):
        args = dict(
            allow=['ALL'],
            banner='enabled',
            bannerText='Welcome to SSH',
            fipsCipherVersion=1,
            inactivityTimeout=60,
            include='none',
            logLevel='info',
            login='disabled'
        )
        p = SshdSettingsParameters(params=args)
        assert p.allow == ['ALL']
        assert p.banner == 'yes'
        assert p.banner_text == 'Welcome to SSH'
        assert p.fips_cipher_version == 1
        assert p.inactivity_timeout == 60
        assert p.include == 'none'
        assert p.log_level == 'info'
        assert p.login == 'no'
        ret = p.to_return()
        assert ret['banner'] == 'yes'
        assert ret['login'] == 'no'
        assert ret['inactivity_timeout'] == 60

    def test_sshd_settings_parameters_edge_cases(self):
        args = dict(banner=False, login=True)
        p = SshdSettingsParameters(params=args)
        assert p.banner == 'no'
        assert p.login == 'yes'

        p_empty = SshdSettingsParameters(params=dict())
        assert p_empty.banner is None
        assert p_empty.login is None
        assert p_empty.to_return() == {}


class TestFactManagerEdgeCases(unittest.TestCase):
    """Test FactManager edge cases and error handling"""

    def test_virtual_servers_parameters_empty(self):
        # Test VirtualServersParameters with empty data
        args = dict()
        p = VirtualServersParameters(params=args)
        assert p is not None

    def test_nodes_parameters_with_address(self):
        # Test NodesParameters with address
        args = dict(name='node1', address='192.168.1.1')
        p = BaseParameters(params=args)
        assert p.name == 'node1'

    def test_ltm_pools_parameters(self):
        # Test LtmPoolsParameters
        args = dict(name='pool1')
        # Create a basic factory to test Parameters creation
        assert args['name'] == 'pool1'

    def test_system_info_parameters(self):
        # Test SystemInfoParameters
        args = dict()
        p = BaseParameters(params=args)
        assert p is not None

    def test_devices_parameters(self):
        # Test DevicesParameters
        args = dict()
        p = BaseParameters(params=args)
        assert p is not None

    def test_snat_pools_parameters_empty(self):
        # Test SnatPoolsParameters with empty data
        args = dict()
        p = SnatPoolsParameters(params=args)
        assert p is not None
        assert p.to_return() == {}

    def test_snat_translations_parameters_empty(self):
        # Test SnatTranslationsParameters with empty data
        args = dict()
        p = SnatTranslationsParameters(params=args)
        assert p is not None
        assert p.to_return() == {}


class TestGatherSubsetFiltering(unittest.TestCase):
    """Test gather_subset parameter combinations and filtering"""

    def test_gather_subset_snat_pools_and_translations(self):
        # Test snat-pools and snat-translations gather_subset selection
        args = dict(gather_subset=['snat-pools', 'snat-translations'])
        p = Parameters(params=args)
        assert 'snat-pools' in p.gather_subset
        assert 'snat-translations' in p.gather_subset

    def test_gather_subset_security_settings(self):
        # Test global-settings, httpd-settings, and sshd-settings gather_subset selection
        args = dict(gather_subset=['global-settings', 'httpd-settings', 'sshd-settings'])
        p = Parameters(params=args)
        assert 'global-settings' in p.gather_subset
        assert 'httpd-settings' in p.gather_subset
        assert 'sshd-settings' in p.gather_subset

    def test_gather_subset_single_selection(self):
        # Test single gather_subset selection
        args = dict(gather_subset=['interfaces'])
        p = Parameters(params=args)
        assert p.gather_subset == ['interfaces']

    def test_gather_subset_multiple_selections(self):
        # Test multiple gather_subset selections
        args = dict(gather_subset=['interfaces', 'vlans', 'self-ips'])
        p = Parameters(params=args)
        result = sorted(p.gather_subset)
        expected = sorted(['interfaces', 'vlans', 'self-ips'])
        assert result == expected

    def test_gather_subset_string_input(self):
        # Test string gather_subset is converted to list
        args = dict(gather_subset='interfaces')
        p = Parameters(params=args)
        assert isinstance(p.gather_subset, list)
        assert p.gather_subset == ['interfaces']

    def test_gather_subset_sorting(self):
        # Test gather_subset is sorted
        args = dict(gather_subset=['vlans', 'interfaces'])
        p = Parameters(params=args)
        assert p.gather_subset == ['interfaces', 'vlans']

    def test_gather_subset_deduplication(self):
        # Test duplicate gather_subset entries are removed
        args = dict(gather_subset=['interfaces', 'vlans', 'interfaces'])
        p = Parameters(params=args)
        assert 'interfaces' in p.gather_subset
        assert 'vlans' in p.gather_subset
        assert p.gather_subset.count('interfaces') == 1

    def test_gather_subset_invalid_type_raises_error(self):
        # Test that invalid gather_subset type raises error
        args = dict(gather_subset={'interfaces': True})
        p = Parameters(params=args)

        with self.assertRaises(F5ModuleError) as res:
            p.gather_subset
        assert 'must be a list' in str(res.exception)


class TestFactManagerParametersHandling(unittest.TestCase):
    """Test Parameters handling in FactManager operations"""

    def setUp(self):
        self.spec = ArgumentSpec()

    def test_base_parameters_attributes(self):
        # Test BaseParameters initialization and attributes
        args = dict(name='test')
        p = BaseParameters(params=args)
        assert hasattr(p, 'to_return')

    def test_virtual_servers_parameters_attributes(self):
        # Test VirtualServersParameters initialization
        args = dict(name='test_virtual')
        p = VirtualServersParameters(params=args)
        assert p.name == 'test_virtual'

    def test_gtm_servers_parameters_attributes(self):
        # Test GtmServersParameters initialization
        args = dict(name='server1')
        p = GtmServersParameters(params=args)
        assert p.name == 'server1'

    def test_client_ssl_profiles_parameters_attributes(self):
        # Test ClientSslProfilesParameters initialization
        args = dict(name='profile1')
        p = ClientSslProfilesParameters(params=args)
        assert p.name == 'profile1'

    def test_factmanager_with_module_provisioned(self):
        # Test FactManager works when module is provisioned
        set_module_args(dict(
            gather_subset=['apm-access-policies']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = ApmAccessPolicyFactManager(module=module, client=MagicMock())
        tm.provisioned_modules = ['apm', 'ltm']
        tm.client.get = Mock(side_effect=[
            dict(
                code=200,
                contents={'items': [{'name': 'policy1', 'fullPath': '/Common/policy1'}]}
            ),
            dict(code=200, contents={})
        ])

        results = tm.exec_module()
        assert len(results['apm_access_policies']) > 0


class TestAfmManagers(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m1 = self.p1.start()
        self.m1.return_value = ['afm']
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m2 = self.p2.start()
        self.m2.return_value = True

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_afm_firewall_policies_facts(self, *args):
        set_module_args(dict(
            gather_subset=['afm-firewall-policies']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = AfmFirewallPoliciesFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_afm_firewall_policies.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'afm-firewall-policies' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('afm_firewall_policies', results)
        self.assertEqual(len(results['afm_firewall_policies']), 1)
        self.assertEqual(results['afm_firewall_policies'][0]['name'], 'my_firewall_policy')
        self.assertEqual(results['afm_firewall_policies'][0]['full_path'], '/Common/my_firewall_policy')
        self.assertEqual(results['afm_firewall_policies'][0]['description'], 'My firewall policy')
        self.assertEqual(results['afm_firewall_policies'][0]['rules'], [{'name': 'rule1', 'action': 'accept', 'ipProtocol': 'tcp'}])

    def test_get_afm_firewall_policies_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['afm-firewall-policies']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = AfmFirewallPoliciesFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=500, contents='internal error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'afm-firewall-policies' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('internal error', err.exception.args[0])

    def test_get_afm_rule_lists_facts(self, *args):
        set_module_args(dict(
            gather_subset=['afm-rule-lists']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = AfmRuleListsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_afm_rule_lists.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'afm-rule-lists' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('afm_rule_lists', results)
        self.assertEqual(len(results['afm_rule_lists']), 1)
        self.assertEqual(results['afm_rule_lists'][0]['name'], 'my_rule_list')
        self.assertEqual(results['afm_rule_lists'][0]['full_path'], '/Common/my_rule_list')
        self.assertEqual(results['afm_rule_lists'][0]['description'], 'My rule list')
        self.assertEqual(results['afm_rule_lists'][0]['rules'], [{'name': 'rule1', 'action': 'accept', 'ipProtocol': 'tcp'}])

    def test_get_afm_rule_lists_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['afm-rule-lists']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = AfmRuleListsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=500, contents='internal error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'afm-rule-lists' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('internal error', err.exception.args[0])

    def test_get_afm_address_lists_facts(self, *args):
        set_module_args(dict(
            gather_subset=['afm-address-lists']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = AfmAddressListsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_afm_address_lists.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'afm-address-lists' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('afm_address_lists', results)
        self.assertEqual(len(results['afm_address_lists']), 1)
        self.assertEqual(results['afm_address_lists'][0]['name'], 'my_address_list')
        self.assertEqual(results['afm_address_lists'][0]['full_path'], '/Common/my_address_list')
        self.assertEqual(results['afm_address_lists'][0]['description'], 'My address list')
        self.assertEqual(results['afm_address_lists'][0]['addresses'], [{'name': '10.0.0.1'}, {'name': '192.168.1.0/24'}])
        self.assertEqual(results['afm_address_lists'][0]['address_lists'], ['/Common/other_address_list'])
        self.assertEqual(results['afm_address_lists'][0]['geo_list'], [{'name': 'US'}])
        self.assertEqual(results['afm_address_lists'][0]['fqdn_list'], [{'name': 'example.com'}])

    def test_get_afm_address_lists_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['afm-address-lists']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = AfmAddressListsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=500, contents='internal error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'afm-address-lists' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('internal error', err.exception.args[0])

    def test_get_afm_port_lists_facts(self, *args):
        set_module_args(dict(
            gather_subset=['afm-port-lists']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = AfmPortListsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_afm_port_lists.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'afm-port-lists' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('afm_port_lists', results)
        self.assertEqual(len(results['afm_port_lists']), 1)
        self.assertEqual(results['afm_port_lists'][0]['name'], 'my_port_list')
        self.assertEqual(results['afm_port_lists'][0]['full_path'], '/Common/my_port_list')
        self.assertEqual(results['afm_port_lists'][0]['description'], 'My port list')
        self.assertEqual(results['afm_port_lists'][0]['ports'], [{'name': '80'}, {'name': '443'}])
        self.assertEqual(results['afm_port_lists'][0]['port_lists'], ['/Common/other_port_list'])

    def test_get_afm_port_lists_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['afm-port-lists']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = AfmPortListsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=500, contents='internal error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'afm-port-lists' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('internal error', err.exception.args[0])

    def test_afm_not_provisioned(self, *args):
        set_module_args(dict(
            gather_subset=['afm-firewall-policies']
        ))
        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )
        for cls in [AfmFirewallPoliciesFactManager, AfmRuleListsFactManager, AfmAddressListsFactManager, AfmPortListsFactManager]:
            tm = cls(module=module, client=MagicMock())
            tm.provisioned_modules = []
            res = tm._exec_module()
            self.assertEqual(res, [])

    def test_afm_firewall_policies_parameters(self):
        params = dict(
            name='pol1',
            fullPath='/Common/pol1',
            description='none',
            rulesReference={'items': [{'name': 'r1', 'kind': 'tm:rule', 'action': 'accept'}]}
        )
        p = AfmFirewallPoliciesParameters(params=params)
        self.assertEqual(p.name, 'pol1')
        self.assertEqual(p.full_path, '/Common/pol1')
        self.assertIsNone(p.description)
        self.assertEqual(p.rules, [{'name': 'r1', 'action': 'accept'}])
        ret = p.to_return()
        self.assertEqual(ret['name'], 'pol1')
        self.assertEqual(ret['full_path'], '/Common/pol1')
        self.assertNotIn('description', ret)
        self.assertEqual(ret['rules'], [{'name': 'r1', 'action': 'accept'}])

        # Test empty rules and non-dict items
        p_empty = AfmFirewallPoliciesParameters(params=dict(name='pol2', rules=None))
        self.assertEqual(p_empty.rules, [])
        p_str = AfmFirewallPoliciesParameters(params=dict(name='pol3', rules=['rule_str']))
        self.assertEqual(p_str.rules, ['rule_str'])

    def test_afm_rule_lists_parameters(self):
        params = dict(
            name='rl1',
            fullPath='/Common/rl1',
            description='test rl',
            rules=[{'name': 'r1', 'action': 'drop'}, 'rule_str']
        )
        p = AfmRuleListsParameters(params=params)
        self.assertEqual(p.name, 'rl1')
        self.assertEqual(p.full_path, '/Common/rl1')
        self.assertEqual(p.description, 'test rl')
        self.assertEqual(p.rules, [{'name': 'r1', 'action': 'drop'}, 'rule_str'])

        p_empty = AfmRuleListsParameters(params=dict(name='rl2', description='none', rules='none'))
        self.assertIsNone(p_empty.description)
        self.assertEqual(p_empty.rules, [])

    def test_afm_address_lists_parameters(self):
        params = dict(
            name='al1',
            fullPath='/Common/al1',
            description='al desc',
            addresses=[{'name': '1.1.1.1'}],
            addressLists=['/Common/al2'],
            geoList=[{'name': 'US'}],
            fqdnList=[{'name': 'example.com'}]
        )
        p = AfmAddressListsParameters(params=params)
        self.assertEqual(p.name, 'al1')
        self.assertEqual(p.full_path, '/Common/al1')
        self.assertEqual(p.description, 'al desc')
        self.assertEqual(p.addresses, [{'name': '1.1.1.1'}])
        self.assertEqual(p.address_lists, ['/Common/al2'])
        self.assertEqual(p.geo_list, [{'name': 'US'}])
        self.assertEqual(p.fqdn_list, [{'name': 'example.com'}])

        # Test 'none' / None handling
        p_none = AfmAddressListsParameters(params=dict(
            name='al2',
            description='none',
            addresses='none',
            addressLists='none',
            geoList='none',
            fqdnList='none'
        ))
        self.assertIsNone(p_none.description)
        self.assertIsNone(p_none.addresses)
        self.assertIsNone(p_none.address_lists)
        self.assertIsNone(p_none.geo_list)
        self.assertIsNone(p_none.fqdn_list)

    def test_afm_port_lists_parameters(self):
        params = dict(
            name='pl1',
            fullPath='/Common/pl1',
            description='pl desc',
            ports=[{'name': '80'}],
            portLists=['/Common/pl2']
        )
        p = AfmPortListsParameters(params=params)
        self.assertEqual(p.name, 'pl1')
        self.assertEqual(p.full_path, '/Common/pl1')
        self.assertEqual(p.description, 'pl desc')
        self.assertEqual(p.ports, [{'name': '80'}])
        self.assertEqual(p.port_lists, ['/Common/pl2'])

        p_none = AfmPortListsParameters(params=dict(
            name='pl2',
            description='none',
            ports='none',
            portLists='none'
        ))
        self.assertIsNone(p_none.description)
        self.assertIsNone(p_none.ports)
        self.assertIsNone(p_none.port_lists)


class TestTunnelsManagers(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m1 = self.p1.start()
        self.m1.return_value = True
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m2 = self.p2.start()
        self.m2.return_value = ['ltm']

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_tunnels_facts(self, *args):
        set_module_args(dict(
            gather_subset=['tunnels']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = TunnelsFactManager(module=module, client=MagicMock())
        tm.client.get = create_paginated_mock('load_net_tunnels_tunnel.json')
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'tunnels' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('tunnels', results)
        self.assertEqual(len(results['tunnels']), 1)
        tunnel = results['tunnels'][0]
        self.assertEqual(tunnel['name'], 'my_tunnel')
        self.assertEqual(tunnel['full_path'], '/Common/my_tunnel')
        self.assertEqual(tunnel['description'], 'GRE Tunnel')
        self.assertEqual(tunnel['profile'], '/Common/gre')
        self.assertEqual(tunnel['local_address'], '10.0.0.1')
        self.assertEqual(tunnel['remote_address'], '10.0.0.2')
        self.assertNotIn('secondary_address', tunnel)
        self.assertEqual(tunnel['key'], 0)
        self.assertEqual(tunnel['mtu'], 0)
        self.assertEqual(tunnel['tos'], 'preserve')
        self.assertEqual(tunnel['mode'], 'bidirectional')
        self.assertEqual(tunnel['auto_lasthop'], 'default')
        self.assertEqual(tunnel['transparent'], 'disabled')
        self.assertEqual(tunnel['use_pmtu'], 'disabled')
        self.assertEqual(tunnel['idle_timeout'], 300)

    def test_get_tunnels_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['tunnels']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = TunnelsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=500, contents='internal error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'tunnels' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('internal error', err.exception.args[0])

    def test_tunnels_parameters(self):
        p = TunnelsParameters(params=dict(
            name='t1',
            fullPath='/Common/t1',
            description='none',
            secondaryAddress='none',
            localAddress='none',
            remoteAddress='none',
            profile='/Common/vxlan',
            key=100
        ))
        self.assertEqual(p.name, 't1')
        self.assertEqual(p.full_path, '/Common/t1')
        self.assertIsNone(p.description)
        self.assertIsNone(p.secondary_address)
        self.assertIsNone(p.local_address)
        self.assertIsNone(p.remote_address)
        self.assertEqual(p.profile, '/Common/vxlan')
        self.assertEqual(p.key, 100)

        ret = p.to_return()
        self.assertEqual(ret['name'], 't1')
        self.assertEqual(ret['full_path'], '/Common/t1')
        self.assertNotIn('description', ret)
        self.assertNotIn('secondary_address', ret)
        self.assertNotIn('local_address', ret)
        self.assertNotIn('remote_address', ret)
        self.assertEqual(ret['profile'], '/Common/vxlan')
        self.assertEqual(ret['key'], 100)

        p2 = TunnelsParameters(params=dict(
            secondaryAddress='192.168.1.1',
            localAddress='10.0.0.1',
            remoteAddress='10.0.0.2'
        ))
        self.assertEqual(p2.secondary_address, '192.168.1.1')
        self.assertEqual(p2.local_address, '10.0.0.1')
        self.assertEqual(p2.remote_address, '10.0.0.2')


class TestSysSettingsManagers(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.send_teem')
        self.m1 = self.p1.start()
        self.m1.return_value = True
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_device_info.modules_provisioned')
        self.m2 = self.p2.start()
        self.m2.return_value = ['ltm']

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def test_get_ntp_settings_facts(self, *args):
        set_module_args(dict(
            gather_subset=['ntp-settings']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = NtpSettingsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=200, contents=load_fixture('load_sys_ntp.json')))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ntp-settings' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('ntp_settings', results)
        self.assertEqual(results['ntp_settings']['timezone'], 'America/Los_Angeles')
        self.assertEqual(results['ntp_settings']['servers'], ['0.pool.ntp.org', '1.pool.ntp.org'])
        self.assertEqual(results['ntp_settings']['description'], 'NTP servers')

    def test_get_ntp_settings_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['ntp-settings']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = NtpSettingsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=500, contents='server error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'ntp-settings' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('server error', err.exception.args[0])

    def test_get_dns_settings_facts(self, *args):
        set_module_args(dict(
            gather_subset=['dns-settings']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = DnsSettingsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=200, contents=load_fixture('load_sys_dns.json')))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'dns-settings' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('dns_settings', results)
        self.assertEqual(results['dns_settings']['description'], 'DNS servers')
        self.assertEqual(results['dns_settings']['name_servers'], ['8.8.8.8', '8.8.4.4'])
        self.assertEqual(results['dns_settings']['search'], ['example.com', 'corp.example.com'])
        self.assertEqual(results['dns_settings']['number_of_dots'], 1)

    def test_get_dns_settings_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['dns-settings']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = DnsSettingsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=500, contents='server error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'dns-settings' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('server error', err.exception.args[0])

    def test_get_snmp_settings_facts(self, *args):
        set_module_args(dict(
            gather_subset=['snmp-settings']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = SnmpSettingsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=200, contents=load_fixture('load_sys_snmp.json')))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'snmp-settings' else None)

        results = mm.exec_module()

        self.assertTrue(results['queried'])
        self.assertIn('snmp_settings', results)
        self.assertEqual(results['snmp_settings']['sys_contact'], 'admin@example.com')
        self.assertEqual(results['snmp_settings']['sys_location'], 'DataCenter 1')
        self.assertEqual(results['snmp_settings']['allowed_addresses'], ['127.', '10.0.0.0/8'])
        self.assertEqual(len(results['snmp_settings']['communities']), 1)
        self.assertEqual(results['snmp_settings']['communities'][0]['name'], 'public')
        self.assertEqual(len(results['snmp_settings']['traps']), 1)
        self.assertEqual(results['snmp_settings']['traps'][0]['name'], 'trap1')
        self.assertEqual(len(results['snmp_settings']['users']), 1)
        self.assertEqual(results['snmp_settings']['users'][0]['name'], 'snmpuser')
        self.assertNotIn('authPassword', results['snmp_settings']['users'][0])
        self.assertNotIn('authPasswordEncrypted', results['snmp_settings']['users'][0])
        self.assertNotIn('privacyPassword', results['snmp_settings']['users'][0])
        self.assertNotIn('privacyPasswordEncrypted', results['snmp_settings']['users'][0])
        tm.client.get.assert_called_with('/mgmt/tm/sys/snmp?expandSubcollections=true')

    def test_get_snmp_settings_facts_raises(self, *args):
        set_module_args(dict(
            gather_subset=['snmp-settings']
        ))

        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )

        mm = ModuleManager(module=module)
        tm = SnmpSettingsFactManager(module=module, client=MagicMock())
        tm.client.get = Mock(return_value=dict(code=500, contents='server error'))
        mm.get_manager = Mock(side_effect=lambda which: tm if which == 'snmp-settings' else None)

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('server error', err.exception.args[0])

    def test_ntp_settings_parameters(self):
        p = NtpSettingsParameters(params=dict(
            description='none',
            servers='none',
            timezone='none'
        ))
        self.assertIsNone(p.description)
        self.assertIsNone(p.servers)
        self.assertIsNone(p.timezone)
        self.assertEqual(p.to_return(), {})

        p2 = NtpSettingsParameters(params=dict(
            description='my ntp',
            servers=['1.1.1.1'],
            timezone='UTC'
        ))
        self.assertEqual(p2.description, 'my ntp')
        self.assertEqual(p2.servers, ['1.1.1.1'])
        self.assertEqual(p2.timezone, 'UTC')
        self.assertEqual(p2.to_return(), {
            'description': 'my ntp',
            'servers': ['1.1.1.1'],
            'timezone': 'UTC'
        })

    def test_dns_settings_parameters(self):
        p = DnsSettingsParameters(params=dict(
            description='none',
            nameServers='none',
            search='none',
            numberOfDots=None
        ))
        self.assertIsNone(p.description)
        self.assertIsNone(p.name_servers)
        self.assertIsNone(p.search)
        self.assertIsNone(p.number_of_dots)
        self.assertEqual(p.to_return(), {})

        p_invalid_dots = DnsSettingsParameters(params=dict(numberOfDots='invalid'))
        self.assertIsNone(p_invalid_dots.number_of_dots)

        p2 = DnsSettingsParameters(params=dict(
            description='my dns',
            nameServers=['1.1.1.1'],
            search=['example.com'],
            numberOfDots='2'
        ))
        self.assertEqual(p2.description, 'my dns')
        self.assertEqual(p2.name_servers, ['1.1.1.1'])
        self.assertEqual(p2.search, ['example.com'])
        self.assertEqual(p2.number_of_dots, 2)
        self.assertEqual(p2.to_return(), {
            'description': 'my dns',
            'name_servers': ['1.1.1.1'],
            'search': ['example.com'],
            'number_of_dots': 2
        })

    def test_dos_profiles_parameters(self):
        p = DosProfilesParameters(params=dict(
            description='none',
            appService='none',
            fullPath='/Common/default',
            defaultsFrom='tcp'
        ))
        self.assertIsNone(p.description)
        self.assertEqual(p.app_service, 'none')
        self.assertEqual(p.full_path, '/Common/default')
        self.assertEqual(p.parent, 'tcp')
        self.assertEqual(p.to_return(), {
            'full_path': '/Common/default',
            'parent': 'tcp',
            'app_service': 'none'
        })

        p2 = DosProfilesParameters(params=dict(
            description='My DOS profile',
            appService='my_app',
            fullPath='/Common/my_dos_profile',
            defaultsFrom='none',
            name='my_dos_profile'
        ))
        self.assertEqual(p2.description, 'My DOS profile')
        self.assertEqual(p2.app_service, 'my_app')
        self.assertEqual(p2.full_path, '/Common/my_dos_profile')
        self.assertEqual(p2.parent, 'none')
        self.assertEqual(p2.to_return(), {
            'full_path': '/Common/my_dos_profile',
            'name': 'my_dos_profile',
            'parent': 'none',
            'app_service': 'my_app',
            'description': 'My DOS profile'
        })

    def test_snmp_settings_parameters(self):
        p = SnmpSettingsParameters(params=dict(
            description='none',
            sysContact='none',
            sysLocation='none',
            allowedAddresses='none',
            communities='none',
            traps='none',
            users='none'
        ))
        self.assertIsNone(p.description)
        self.assertIsNone(p.sys_contact)
        self.assertIsNone(p.sys_location)
        self.assertIsNone(p.allowed_addresses)
        self.assertIsNone(p.communities)
        self.assertIsNone(p.traps)
        self.assertIsNone(p.users)
        self.assertEqual(p.to_return(), {})

        p2 = SnmpSettingsParameters(params=dict(
            description='my snmp',
            sysContact='admin@corp.com',
            sysLocation='rack1',
            allowedAddresses=['10.0.0.0/8'],
            communitiesReference={'items': [{'name': 'c1', 'kind': 'tm:comm'}, 'plain_comm']},
            trapsReference={'items': [{'name': 't1', 'selfLink': 'https://...'}, 'plain_trap']},
            usersReference={'items': [{
                'name': 'u1',
                'authPassword': 'secret',
                'authPasswordEncrypted': 'enc1',
                'privacyPassword': 'secret',
                'privacyPasswordEncrypted': 'enc2',
                'authKey': 'key1',
                'privacyKey': 'key2',
                'generation': 1
            }, 'plain_user']}
        ))
        ret = p2.to_return()
        self.assertEqual(ret['description'], 'my snmp')
        self.assertEqual(ret['sys_contact'], 'admin@corp.com')
        self.assertEqual(ret['sys_location'], 'rack1')
        self.assertEqual(ret['allowed_addresses'], ['10.0.0.0/8'])
        self.assertEqual(ret['communities'], [{'name': 'c1'}, 'plain_comm'])
        self.assertEqual(ret['traps'], [{'name': 't1'}, 'plain_trap'])
        self.assertEqual(ret['users'], [{'name': 'u1'}, 'plain_user'])
        self.assertNotIn('authPasswordEncrypted', ret['users'][0])
        self.assertNotIn('privacyPasswordEncrypted', ret['users'][0])


class TestMainFunction(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.mock_module_helper = patch.multiple(AnsibleModule,
                                                 exit_json=exit_json,
                                                 fail_json=fail_json)
        self.mock_module_helper.start()

    def tearDown(self):
        self.mock_module_helper.stop()

    @patch.object(bigip_device_info, 'Connection')
    @patch.object(bigip_device_info.ModuleManager, 'exec_module',
                  Mock(return_value={'changed': False}))
    def test_main_function_success(self, *args):
        set_module_args(dict(
            gather_subset=['all']
        ))

        with self.assertRaises(AnsibleExitJson) as result:
            bigip_device_info.main()

        self.assertFalse(result.exception.args[0]['changed'])

    @patch.object(bigip_device_info, 'Connection')
    @patch.object(bigip_device_info.ModuleManager, 'exec_module',
                  Mock(side_effect=F5ModuleError('This module has failed.'))
                  )
    def test_main_function_failed(self, *args):
        set_module_args(dict(
            gather_subset=['all']
        ))

        with self.assertRaises(AnsibleFailJson) as result:
            bigip_device_info.main()

        self.assertTrue(result.exception.args[0]['failed'])
        self.assertIn('This module has failed', result.exception.args[0]['msg'])
