# -*- coding: utf-8 -*-
#
# Copyright: (c) 2026, F5 Networks Inc.
# GNU General Public License v3.0 (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import (absolute_import, division, print_function)
__metaclass__ = type

import json
import os

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.f5networks.f5_bigip.plugins.modules import bigip_afm_address_list
from ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_afm_address_list import (
    ApiParameters, ArgumentSpec, Difference, ModuleManager, ModuleParameters, ReportableChanges,
    UsableChanges, normalize_address, to_entries, to_names
)
from ansible_collections.f5networks.f5_bigip.plugins.module_utils.common import F5ModuleError
from ansible_collections.f5networks.f5_bigip.tests.compat import unittest
from ansible_collections.f5networks.f5_bigip.tests.compat.mock import Mock, MagicMock, patch
from ansible_collections.f5networks.f5_bigip.tests.modules.utils import (
    set_module_args, fail_json, exit_json, AnsibleExitJson, AnsibleFailJson
)


fixture_path = os.path.join(os.path.dirname(__file__), 'fixtures')
fixture_data = {}


def load_fixture(name):
    path = os.path.join(fixture_path, name)

    if path in fixture_data:
        return fixture_data[path]

    with open(path) as f:
        data = f.read()

    try:
        data = json.loads(data)
    except Exception:
        pass

    fixture_data[path] = data
    return data


class TestParameters(unittest.TestCase):
    def test_module_parameters(self):
        args = dict(
            name='my_address_list',
            description='My address list',
            addresses=['10.0.0.1', '192.168.1.0/24'],
            address_ranges=['10.0.0.10-10.0.0.20'],
            address_lists=['other_address_list', '/Foo/third_address_list'],
            partition='Bar',
        )

        p = ModuleParameters(params=args)

        self.assertEqual(p.name, 'my_address_list')
        self.assertEqual(p.description, 'My address list')
        self.assertEqual(p.addresses, ['10.0.0.1', '192.168.1.0/24'])
        self.assertEqual(p.address_ranges, ['10.0.0.10-10.0.0.20'])
        self.assertEqual(p.address_lists, ['/Bar/other_address_list', '/Foo/third_address_list'])

    def test_module_parameters_unset_lists_are_none(self):
        p = ModuleParameters(params=dict(name='my_address_list'))

        self.assertIsNone(p.addresses)
        self.assertIsNone(p.address_ranges)
        self.assertIsNone(p.address_lists)
        self.assertEqual(p.partition, 'Common')

    def test_module_parameters_empty_lists_are_kept(self):
        p = ModuleParameters(params=dict(name='my_address_list', addresses=[], address_ranges=[], address_lists=[]))

        self.assertEqual(p.addresses, [])
        self.assertEqual(p.address_ranges, [])
        self.assertEqual(p.address_lists, [])

    def test_api_parameters(self):
        args = load_fixture('load_afm_address_list_module.json')

        p = ApiParameters(params=args)

        self.assertEqual(p.full_path, '/Common/my_address_list')
        self.assertEqual(p.description, 'My address list')
        self.assertEqual(p.addresses, ['10.0.0.1', '192.168.1.0/24'])
        self.assertEqual(p.address_ranges, ['10.0.0.10-10.0.0.20'])
        self.assertEqual(p.address_lists, ['/Common/other_address_list'])

    def test_module_parameters_reject_range_in_addresses(self):
        p = ModuleParameters(params=dict(name='my_address_list', addresses=['10.0.0.1-10.0.0.5']))

        with self.assertRaises(F5ModuleError) as err:
            p.addresses

        self.assertIn('address_ranges', err.exception.args[0])

    def test_module_parameters_reject_range_without_end(self):
        p = ModuleParameters(params=dict(name='my_address_list', address_ranges=['10.0.0.1']))

        with self.assertRaises(F5ModuleError) as err:
            p.address_ranges

        self.assertIn('start-end', err.exception.args[0])

    def test_normalize_address_writes_ipv6_the_way_the_device_stores_it(self):
        # The first three are the forms that a BIG-IP 21.0.0.1 was seen to rewrite.
        self.assertEqual(normalize_address('2001:DB8::/64'), '2001:db8::/64')
        self.assertEqual(normalize_address('2001:0db8:0000::1'), '2001:db8::1')
        self.assertEqual(normalize_address('2001:DB8::10'), '2001:db8::10')
        self.assertEqual(normalize_address('2001:db8::/64'), '2001:db8::/64')
        self.assertEqual(normalize_address('::1'), '::1')
        self.assertEqual(normalize_address('2001:0DB8:0:0:0:0:0:1/128'), '2001:db8::1/128')

    def test_normalize_address_keeps_the_route_domain_and_the_prefix_only_when_given(self):
        self.assertEqual(normalize_address('2001:DB8::1%2'), '2001:db8::1%2')
        self.assertEqual(normalize_address('2001:DB8::1%2/64'), '2001:db8::1%2/64')
        self.assertEqual(normalize_address('2001:db8::1'), '2001:db8::1')

    def test_normalize_address_leaves_ipv4_as_it_is(self):
        for value in ('10.0.0.1', '10.0.0.1/32', '192.168.1.5/24', '10.0.0.1%3', '10.0.0.1%3/24'):
            self.assertEqual(normalize_address(value), value)

    def test_normalize_address_leaves_values_it_does_not_recognise_to_the_device(self):
        for value in ('10.0.0.1/xx', 'not an address', '%2'):
            self.assertEqual(normalize_address(value), value)

    def test_normalize_address_rejects_an_invalid_ipv6_address(self):
        for value in ('2001:db8::g', '2001:db8:::1', '12345::1/64'):
            with self.assertRaises(F5ModuleError) as err:
                normalize_address(value)
            self.assertIn("'{0}' is not a valid IPv6 address".format(value), err.exception.args[0])

    def test_module_parameters_normalize_ipv6_addresses_and_ranges(self):
        p = ModuleParameters(params=dict(
            name='my_address_list',
            addresses=['2001:DB8::/64', '2001:0db8:0000::1', '10.0.0.1'],
            address_ranges=['2001:DB8::10-2001:0DB8::20', '10.0.0.10-10.0.0.20'],
        ))

        self.assertEqual(p.addresses, ['2001:db8::/64', '2001:db8::1', '10.0.0.1'])
        self.assertEqual(p.address_ranges, ['2001:db8::10-2001:db8::20', '10.0.0.10-10.0.0.20'])

    def test_module_parameters_reject_an_invalid_ipv6_range_end(self):
        p = ModuleParameters(params=dict(name='my_address_list', address_ranges=['2001:db8::10-2001:db8::zz']))

        with self.assertRaises(F5ModuleError) as err:
            p.address_ranges

        self.assertIn('is not a valid IPv6 address', err.exception.args[0])

    def test_api_parameters_minimal(self):
        p = ApiParameters(params=load_fixture('load_afm_address_list_minimal.json'))

        self.assertIsNone(p.description)
        self.assertIsNone(p.addresses)
        self.assertIsNone(p.address_ranges)
        self.assertIsNone(p.address_lists)

    def test_api_parameters_nested_list_as_dict(self):
        p = ApiParameters(params=dict(addressLists=[
            {'name': 'other', 'fullPath': '/Common/other'},
            {'name': 'second', 'partition': 'Foo'},
            {'name': 'third'},
        ]))

        self.assertEqual(p.address_lists, ['/Common/other', '/Foo/second', 'third'])

    def test_usable_changes_build_api_payload(self):
        c = UsableChanges(params=dict(
            description='foo',
            addresses=['10.0.0.1'],
            address_ranges=['10.0.0.10-10.0.0.20'],
            address_lists=['/Common/other'],
        ))

        self.assertEqual(c.api_params(), dict(
            description='foo',
            addressLists=['/Common/other'],
        ))

    def test_usable_changes_empty_payload(self):
        self.assertEqual(UsableChanges().api_params(), {})

    def test_reportable_changes(self):
        c = ReportableChanges(params=dict(
            addresses=['10.0.0.1'],
            address_ranges=['10.0.0.10-10.0.0.20'],
            address_lists=['/Common/other'],
        ))

        self.assertEqual(c.to_return(), dict(
            addresses=['10.0.0.1'],
            address_ranges=['10.0.0.10-10.0.0.20'],
            address_lists=['/Common/other'],
        ))

    def test_helpers_handle_none(self):
        self.assertIsNone(to_names(None))
        self.assertEqual(to_names([]), [])
        self.assertEqual(to_entries([]), [])

    def test_argument_spec(self):
        spec = ArgumentSpec().argument_spec

        self.assertTrue(spec['name']['required'])
        self.assertEqual(spec['state']['choices'], ['present', 'absent'])
        self.assertEqual(spec['partition']['default'], 'Common')
        for option in ('addresses', 'address_ranges', 'address_lists'):
            self.assertEqual(spec[option]['type'], 'list')
            self.assertEqual(spec[option]['elements'], 'str')


class TestDifference(unittest.TestCase):
    def setUp(self):
        self.have = ApiParameters(params=load_fixture('load_afm_address_list_module.json'))

    def test_no_difference_ignores_order(self):
        want = ModuleParameters(params=dict(
            name='my_address_list',
            description='My address list',
            addresses=['192.168.1.0/24', '10.0.0.1'],
            address_ranges=['10.0.0.10-10.0.0.20'],
            address_lists=['/Common/other_address_list'],
        ))
        diff = Difference(want, self.have)

        for param in ('description', 'addresses', 'address_ranges', 'address_lists'):
            self.assertIsNone(diff.compare(param))

    def test_unspecified_options_are_not_compared(self):
        diff = Difference(ModuleParameters(params=dict(name='my_address_list')), self.have)

        for param in ('description', 'addresses', 'address_ranges', 'address_lists'):
            self.assertIsNone(diff.compare(param))

    def test_differences(self):
        want = ModuleParameters(params=dict(
            name='my_address_list',
            description='changed',
            addresses=['10.0.0.1'],
            address_ranges=['10.0.0.30-10.0.0.40'],
            address_lists=['another'],
        ))
        diff = Difference(want, self.have)

        self.assertEqual(diff.compare('description'), 'changed')
        self.assertEqual(diff.compare('addresses'), ['10.0.0.1'])
        self.assertEqual(diff.compare('address_ranges'), ['10.0.0.30-10.0.0.40'])
        self.assertEqual(diff.compare('address_lists'), ['/Common/another'])

    def test_empty_list_removes_existing_entries(self):
        want = ModuleParameters(params=dict(name='my_address_list', addresses=[]))

        self.assertEqual(Difference(want, self.have).compare('addresses'), [])

    def test_empty_list_on_empty_device_object_is_no_change(self):
        have = ApiParameters(params=load_fixture('load_afm_address_list_minimal.json'))
        want = ModuleParameters(params=dict(name='empty_address_list', addresses=[], description=''))
        diff = Difference(want, have)

        self.assertIsNone(diff.compare('addresses'))
        self.assertIsNone(diff.compare('description'))

    def test_empty_description_removes_existing_description(self):
        want = ModuleParameters(params=dict(name='my_address_list', description=''))

        self.assertEqual(Difference(want, self.have).compare('description'), '')

    def test_default_comparison_for_other_parameters(self):
        want = ModuleParameters(params=dict(name='my_address_list'))

        self.assertIsNone(Difference(want, self.have).compare('name'))
        self.assertEqual(Difference(want, ApiParameters(params=dict(name='other'))).compare('name'), 'my_address_list')


class TestManager(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_afm_address_list.send_teem')
        self.m1 = self.p1.start()
        self.m1.return_value = True
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_afm_address_list.F5Client')
        self.m2 = self.p2.start()
        self.m2.return_value = MagicMock()
        self.mock_module_helper = patch.multiple(AnsibleModule,
                                                 exit_json=exit_json,
                                                 fail_json=fail_json)
        self.mock_module_helper.start()

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()
        self.mock_module_helper.stop()

    def _manager(self, args):
        set_module_args(args)
        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )
        return ModuleManager(module=module)

    def test_create_address_list(self, *args):
        mm = self._manager(dict(
            name='my_address_list',
            description='My address list',
            addresses=['10.0.0.1', '192.168.1.0/24'],
            address_ranges=['10.0.0.10-10.0.0.20'],
            address_lists=['other_address_list'],
            state='present',
        ))
        mm.client.get.return_value = dict(code=404, contents='not found')
        mm.client.post.return_value = dict(code=200, contents=load_fixture('load_afm_address_list_module.json'))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['addresses'], ['10.0.0.1', '192.168.1.0/24'])
        self.assertEqual(results['address_ranges'], ['10.0.0.10-10.0.0.20'])
        self.assertEqual(results['address_lists'], ['/Common/other_address_list'])
        self.assertEqual(results['description'], 'My address list')
        self.assertEqual(mm.client.post.call_args[0][0], '/mgmt/tm/security/firewall/address-list')
        self.assertEqual(mm.client.post.call_args[1]['data'], dict(
            name='my_address_list',
            partition='Common',
            description='My address list',
            addresses=[dict(name='10.0.0.1'), dict(name='192.168.1.0/24'), dict(name='10.0.0.10-10.0.0.20')],
            addressLists=['/Common/other_address_list'],
        ))

    def test_create_address_list_in_partition(self, *args):
        mm = self._manager(dict(name='my_address_list', addresses=['10.0.0.1'], partition='Foo'))
        mm.client.get.return_value = dict(code=404, contents='not found')
        mm.client.post.return_value = dict(code=201, contents={})

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(mm.client.get.call_args[0][0], '/mgmt/tm/security/firewall/address-list/~Foo~my_address_list')
        self.assertEqual(mm.client.post.call_args[1]['data']['partition'], 'Foo')

    def test_create_address_list_without_entries(self, *args):
        mm = self._manager(dict(name='my_address_list'))
        mm.client.get.return_value = dict(code=404, contents='not found')
        mm.client.post.return_value = dict(code=200, contents={})

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(mm.client.post.call_args[1]['data'], dict(name='my_address_list', partition='Common'))

    def test_create_address_list_check_mode(self, *args):
        mm = self._manager(dict(name='my_address_list', addresses=['10.0.0.1'], _ansible_check_mode=True))
        mm.client.get.return_value = dict(code=404, contents='not found')

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertFalse(mm.client.post.called)

    def test_create_address_list_failure(self, *args):
        mm = self._manager(dict(name='my_address_list', addresses=['999.1.1.1']))
        mm.client.get.return_value = dict(code=404, contents='not found')
        mm.client.post.return_value = dict(code=400, contents='invalid address')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid address', err.exception.args[0])

    def test_exists_unexpected_response(self, *args):
        mm = self._manager(dict(name='my_address_list'))
        mm.client.get.return_value = dict(code=503, contents='internal server error')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('internal server error', err.exception.args[0])

    def test_update_address_list(self, *args):
        mm = self._manager(dict(
            name='my_address_list',
            description='changed',
            addresses=['10.0.0.1', '10.0.0.2'],
            address_ranges=[],
            address_lists=['/Common/another'],
        ))
        mm.client.get.return_value = dict(code=200, contents=load_fixture('load_afm_address_list_module.json'))
        mm.client.patch.return_value = dict(code=200, contents={})

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['description'], 'changed')
        self.assertEqual(results['addresses'], ['10.0.0.1', '10.0.0.2'])
        self.assertEqual(results['address_ranges'], [])
        self.assertEqual(results['address_lists'], ['/Common/another'])
        self.assertEqual(mm.client.patch.call_args[0][0], '/mgmt/tm/security/firewall/address-list/~Common~my_address_list')
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(
            description='changed',
            addresses=[dict(name='10.0.0.1'), dict(name='10.0.0.2')],
            addressLists=['/Common/another'],
        ))

    def test_update_only_sends_changed_options(self, *args):
        mm = self._manager(dict(
            name='my_address_list',
            description='My address list',
            addresses=['10.0.0.1', '192.168.1.0/24', '10.9.9.9'],
        ))
        mm.client.get.return_value = dict(code=200, contents=load_fixture('load_afm_address_list_module.json'))
        mm.client.patch.return_value = dict(code=200, contents={})

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(
            addresses=[
                dict(name='10.0.0.1'), dict(name='192.168.1.0/24'), dict(name='10.9.9.9'),
                dict(name='10.0.0.10-10.0.0.20'),
            ],
        ))
        self.assertNotIn('description', results)

    def test_update_ranges_keeps_existing_addresses(self, *args):
        mm = self._manager(dict(name='my_address_list', address_ranges=['10.5.0.1-10.5.0.9']))
        mm.client.get.return_value = dict(code=200, contents=load_fixture('load_afm_address_list_module.json'))
        mm.client.patch.return_value = dict(code=200, contents={})

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['address_ranges'], ['10.5.0.1-10.5.0.9'])
        self.assertNotIn('addresses', results)
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(
            addresses=[dict(name='10.0.0.1'), dict(name='192.168.1.0/24'), dict(name='10.5.0.1-10.5.0.9')],
        ))

    def test_update_clear_ranges_keeps_existing_addresses(self, *args):
        mm = self._manager(dict(name='my_address_list', address_ranges=[]))
        mm.client.get.return_value = dict(code=200, contents=load_fixture('load_afm_address_list_module.json'))
        mm.client.patch.return_value = dict(code=200, contents={})

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(
            addresses=[dict(name='10.0.0.1'), dict(name='192.168.1.0/24')],
        ))

    def test_update_description_only_does_not_send_addresses(self, *args):
        mm = self._manager(dict(name='my_address_list', description='changed'))
        mm.client.get.return_value = dict(code=200, contents=load_fixture('load_afm_address_list_module.json'))
        mm.client.patch.return_value = dict(code=200, contents={})

        mm.exec_module()

        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(description='changed'))

    def test_update_address_list_idempotent(self, *args):
        mm = self._manager(dict(
            name='my_address_list',
            description='My address list',
            addresses=['192.168.1.0/24', '10.0.0.1'],
            address_ranges=['10.0.0.10-10.0.0.20'],
            address_lists=['other_address_list'],
        ))
        mm.client.get.return_value = dict(code=200, contents=load_fixture('load_afm_address_list_module.json'))

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.patch.called)
        self.assertFalse(mm.client.post.called)

    def test_update_with_ipv6_written_differently_from_the_device_is_idempotent(self, *args):
        # The BIG-IP stores these as 2001:db8::/64, 2001:db8::1 and 2001:db8::10-2001:db8::20.
        mm = self._manager(dict(
            name='my_address_list',
            addresses=['2001:DB8::/64', '2001:0db8:0000::1', '10.0.0.1/32'],
            address_ranges=['2001:DB8::10-2001:0DB8::20'],
        ))
        mm.client.get.return_value = dict(code=200, contents=dict(
            name='my_address_list', partition='Common', fullPath='/Common/my_address_list',
            addresses=[
                dict(name='2001:db8::/64'), dict(name='2001:db8::1'), dict(name='10.0.0.1/32'),
                dict(name='2001:db8::10-2001:db8::20'),
            ],
        ))

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.patch.called)
        self.assertFalse(mm.client.post.called)

    def test_update_sends_ipv6_the_way_the_device_stores_it(self, *args):
        mm = self._manager(dict(
            name='my_address_list',
            addresses=['2001:DB8::/64'],
            address_ranges=['2001:DB8::10-2001:0DB8::20'],
        ))
        mm.client.get.return_value = dict(code=200, contents=load_fixture('load_afm_address_list_module.json'))
        mm.client.patch.return_value = dict(code=200, contents={})

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['addresses'], ['2001:db8::/64'])
        self.assertEqual(results['address_ranges'], ['2001:db8::10-2001:db8::20'])
        self.assertEqual(
            sorted(entry['name'] for entry in mm.client.patch.call_args[1]['data']['addresses']),
            ['2001:db8::/64', '2001:db8::10-2001:db8::20']
        )

    def test_create_with_an_invalid_ipv6_address_fails_before_the_device_is_called(self, *args):
        mm = self._manager(dict(name='my_address_list', addresses=['2001:db8::g']))
        mm.client.get.return_value = dict(code=404, contents='not found')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('is not a valid IPv6 address', err.exception.args[0])
        self.assertFalse(mm.client.post.called)

    def test_update_with_only_name_is_idempotent(self, *args):
        mm = self._manager(dict(name='my_address_list'))
        mm.client.get.return_value = dict(code=200, contents=load_fixture('load_afm_address_list_module.json'))

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.patch.called)

    def test_update_remove_all_entries(self, *args):
        mm = self._manager(dict(
            name='my_address_list', description='', addresses=[], address_ranges=[], address_lists=[]
        ))
        mm.client.get.return_value = dict(code=200, contents=load_fixture('load_afm_address_list_module.json'))
        mm.client.patch.return_value = dict(code=200, contents={})

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(
            description='', addresses=[], addressLists=[]
        ))

    def test_update_address_list_check_mode(self, *args):
        mm = self._manager(dict(name='my_address_list', addresses=['10.9.9.9'], _ansible_check_mode=True))
        mm.client.get.return_value = dict(code=200, contents=load_fixture('load_afm_address_list_module.json'))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertFalse(mm.client.patch.called)

    def test_update_address_list_failure(self, *args):
        mm = self._manager(dict(name='my_address_list', addresses=['10.9.9.9']))
        mm.client.get.return_value = dict(code=200, contents=load_fixture('load_afm_address_list_module.json'))
        mm.client.patch.return_value = dict(code=400, contents='invalid address')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid address', err.exception.args[0])

    def test_update_read_failure(self, *args):
        mm = self._manager(dict(name='my_address_list', addresses=['10.9.9.9']))
        mm.exists = Mock(return_value=True)
        mm.client.get.return_value = dict(code=500, contents='read failed')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('read failed', err.exception.args[0])

    def test_remove_address_list(self, *args):
        mm = self._manager(dict(name='my_address_list', state='absent'))
        mm.client.get.side_effect = [
            dict(code=200, contents=load_fixture('load_afm_address_list_module.json')),
            dict(code=404, contents='not found'),
        ]
        mm.client.delete.return_value = dict(code=200, contents={})

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(mm.client.delete.call_args[0][0], '/mgmt/tm/security/firewall/address-list/~Common~my_address_list')

    def test_remove_address_list_idempotent(self, *args):
        mm = self._manager(dict(name='my_address_list', state='absent'))
        mm.client.get.return_value = dict(code=404, contents='not found')

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.delete.called)

    def test_remove_address_list_check_mode(self, *args):
        mm = self._manager(dict(name='my_address_list', state='absent', _ansible_check_mode=True))
        mm.client.get.return_value = dict(code=200, contents=load_fixture('load_afm_address_list_module.json'))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertFalse(mm.client.delete.called)

    def test_remove_address_list_failure(self, *args):
        mm = self._manager(dict(name='my_address_list', state='absent'))
        mm.client.get.return_value = dict(code=200, contents=load_fixture('load_afm_address_list_module.json'))
        mm.client.delete.return_value = dict(code=400, contents='address list is in use')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('in use', err.exception.args[0])

    def test_remove_address_list_still_exists(self, *args):
        mm = self._manager(dict(name='my_address_list', state='absent'))
        mm.client.get.return_value = dict(code=200, contents=load_fixture('load_afm_address_list_module.json'))
        mm.client.delete.return_value = dict(code=200, contents={})

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('Failed to delete', err.exception.args[0])

    def test_announce_deprecations(self, *args):
        mm = self._manager(dict(name='my_address_list'))
        result = {'__warnings': [dict(msg='old option', version='9.9.9')]}

        mm._announce_deprecations(result)

        mm.client.module.deprecate.assert_called_once_with(msg='old option', version='9.9.9')
        self.assertNotIn('__warnings', result)

    def test_main_success(self, *args):
        set_module_args(dict(name='my_address_list', addresses=['10.0.0.1']))

        with patch.object(bigip_afm_address_list, 'Connection'), \
                patch.object(bigip_afm_address_list.ModuleManager, 'exec_module') as exec_module:
            exec_module.return_value = dict(changed=True)
            with self.assertRaises(AnsibleExitJson) as result:
                bigip_afm_address_list.main()

        self.assertTrue(result.exception.args[0]['changed'])

    def test_main_failure(self, *args):
        set_module_args(dict(name='my_address_list', addresses=['10.0.0.1']))

        with patch.object(bigip_afm_address_list, 'Connection'), \
                patch.object(bigip_afm_address_list.ModuleManager, 'exec_module') as exec_module:
            exec_module.side_effect = F5ModuleError('boom')
            with self.assertRaises(AnsibleFailJson) as result:
                bigip_afm_address_list.main()

        self.assertEqual(result.exception.args[0]['msg'], 'boom')
