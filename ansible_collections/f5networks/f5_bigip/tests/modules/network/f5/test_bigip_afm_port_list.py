# -*- coding: utf-8 -*-
#
# Copyright: (c) 2026, F5 Networks Inc.
# GNU General Public License v3.0 (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import (absolute_import, division, print_function)
__metaclass__ = type

import json
import os

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.f5networks.f5_bigip.plugins.modules import bigip_afm_port_list
from ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_afm_port_list import (
    ApiParameters, ArgumentSpec, Difference, ModuleManager, ModuleParameters, ReportableChanges,
    UsableChanges, to_entries, to_names
)
from ansible_collections.f5networks.f5_bigip.plugins.module_utils.common import F5ModuleError
from ansible_collections.f5networks.f5_bigip.tests.compat import unittest
from ansible_collections.f5networks.f5_bigip.tests.compat.mock import Mock, MagicMock, patch
from ansible_collections.f5networks.f5_bigip.tests.modules.utils import (
    set_module_args, fail_json, exit_json, AnsibleExitJson, AnsibleFailJson
)


fixture_path = os.path.join(os.path.dirname(__file__), 'fixtures')
fixture_data = {}

LIST_URI = '/mgmt/tm/security/firewall/port-list/~Common~my_port_list'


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
            name='my_port_list',
            description='My port list',
            ports=['80', '443'],
            port_ranges=['8000-8100'],
            port_lists=['other_port_list', '/Foo/third_port_list'],
            partition='Bar',
        )

        p = ModuleParameters(params=args)

        self.assertEqual(p.name, 'my_port_list')
        self.assertEqual(p.description, 'My port list')
        self.assertEqual(p.ports, ['80', '443'])
        self.assertEqual(p.port_ranges, ['8000-8100'])
        self.assertEqual(p.port_lists, ['/Bar/other_port_list', '/Foo/third_port_list'])

    def test_module_parameters_unset_lists_are_none(self):
        p = ModuleParameters(params=dict(name='my_port_list'))

        self.assertIsNone(p.ports)
        self.assertIsNone(p.port_ranges)
        self.assertIsNone(p.port_lists)
        self.assertEqual(p.partition, 'Common')

    def test_module_parameters_empty_lists_are_kept(self):
        p = ModuleParameters(params=dict(name='my_port_list', ports=[], port_ranges=[], port_lists=[]))

        self.assertEqual(p.ports, [])
        self.assertEqual(p.port_ranges, [])
        self.assertEqual(p.port_lists, [])

    def test_module_parameters_reject_range_in_ports(self):
        p = ModuleParameters(params=dict(name='my_port_list', ports=['8000-8100']))

        with self.assertRaises(F5ModuleError) as err:
            p.ports

        self.assertIn('port_ranges', err.exception.args[0])

    def test_module_parameters_reject_range_without_end(self):
        p = ModuleParameters(params=dict(name='my_port_list', port_ranges=['8000']))

        with self.assertRaises(F5ModuleError) as err:
            p.port_ranges

        self.assertIn('start-end', err.exception.args[0])

    def test_api_parameters(self):
        p = ApiParameters(params=load_fixture('load_afm_port_list_module.json'))

        self.assertEqual(p.full_path, '/Common/my_port_list')
        self.assertEqual(p.description, 'My port list')
        self.assertEqual(p.ports, ['80', '443'])
        self.assertEqual(p.port_ranges, ['8000-8100'])
        self.assertEqual(p.port_lists, ['/Common/other_port_list'])

    def test_api_parameters_minimal(self):
        p = ApiParameters(params=load_fixture('load_afm_port_list_minimal.json'))

        self.assertIsNone(p.description)
        self.assertIsNone(p.ports)
        self.assertIsNone(p.port_ranges)
        self.assertIsNone(p.port_lists)

    def test_api_parameters_nested_list_as_dict(self):
        p = ApiParameters(params=dict(portLists=[
            {'name': 'other', 'fullPath': '/Common/other'},
            {'name': 'second', 'partition': 'Foo'},
            {'name': 'third'},
        ]))

        self.assertEqual(p.port_lists, ['/Common/other', '/Foo/second', 'third'])

    def test_usable_changes_build_api_payload(self):
        c = UsableChanges(params=dict(
            description='foo',
            ports=['80'],
            port_ranges=['8000-8100'],
            port_lists=['/Common/other'],
        ))

        self.assertEqual(c.api_params(), dict(description='foo', portLists=['/Common/other']))

    def test_usable_changes_empty_payload(self):
        self.assertEqual(UsableChanges().api_params(), {})

    def test_reportable_changes(self):
        c = ReportableChanges(params=dict(ports=['80'], port_ranges=['8000-8100'], port_lists=['/Common/other']))

        self.assertEqual(c.to_return(), dict(ports=['80'], port_ranges=['8000-8100'], port_lists=['/Common/other']))

    def test_helpers(self):
        self.assertIsNone(to_names(None))
        self.assertEqual(to_names([]), [])
        self.assertEqual(to_entries([]), [])
        self.assertEqual(to_entries(['80']), [dict(name='80')])

    def test_argument_spec(self):
        spec = ArgumentSpec().argument_spec

        self.assertTrue(spec['name']['required'])
        self.assertEqual(spec['state']['choices'], ['present', 'absent'])
        self.assertEqual(spec['partition']['default'], 'Common')
        for option in ('ports', 'port_ranges', 'port_lists'):
            self.assertEqual(spec[option]['type'], 'list')
            self.assertEqual(spec[option]['elements'], 'str')


class TestDifference(unittest.TestCase):
    def setUp(self):
        self.have = ApiParameters(params=load_fixture('load_afm_port_list_module.json'))

    def test_no_difference_ignores_order(self):
        want = ModuleParameters(params=dict(
            name='my_port_list',
            description='My port list',
            ports=['443', '80'],
            port_ranges=['8000-8100'],
            port_lists=['/Common/other_port_list'],
        ))
        diff = Difference(want, self.have)

        for param in ('description', 'ports', 'port_ranges', 'port_lists'):
            self.assertIsNone(diff.compare(param))

    def test_unspecified_options_are_not_compared(self):
        diff = Difference(ModuleParameters(params=dict(name='my_port_list')), self.have)

        for param in ('description', 'ports', 'port_ranges', 'port_lists'):
            self.assertIsNone(diff.compare(param))

    def test_differences(self):
        want = ModuleParameters(params=dict(
            name='my_port_list',
            description='changed',
            ports=['80'],
            port_ranges=['9000-9100'],
            port_lists=['another'],
        ))
        diff = Difference(want, self.have)

        self.assertEqual(diff.compare('description'), 'changed')
        self.assertEqual(diff.compare('ports'), ['80'])
        self.assertEqual(diff.compare('port_ranges'), ['9000-9100'])
        self.assertEqual(diff.compare('port_lists'), ['/Common/another'])

    def test_empty_list_removes_existing_entries(self):
        want = ModuleParameters(params=dict(name='my_port_list', ports=[]))

        self.assertEqual(Difference(want, self.have).compare('ports'), [])

    def test_empty_values_on_empty_device_object_are_no_change(self):
        have = ApiParameters(params=load_fixture('load_afm_port_list_minimal.json'))
        want = ModuleParameters(params=dict(name='empty_port_list', ports=[], description=''))
        diff = Difference(want, have)

        self.assertIsNone(diff.compare('ports'))
        self.assertIsNone(diff.compare('description'))

    def test_empty_description_removes_existing_description(self):
        want = ModuleParameters(params=dict(name='my_port_list', description=''))

        self.assertEqual(Difference(want, self.have).compare('description'), '')

    def test_default_comparison_for_other_parameters(self):
        want = ModuleParameters(params=dict(name='my_port_list'))

        self.assertIsNone(Difference(want, self.have).compare('name'))
        self.assertEqual(Difference(want, ApiParameters(params=dict(name='other'))).compare('name'), 'my_port_list')


class TestManager(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_afm_port_list.send_teem')
        self.m1 = self.p1.start()
        self.m1.return_value = True
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_afm_port_list.F5Client')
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

    def _existing(self, args):
        mm = self._manager(args)
        mm.client.get.return_value = dict(code=200, contents=load_fixture('load_afm_port_list_module.json'))
        mm.client.patch.return_value = dict(code=200, contents={})
        return mm

    def test_create_port_list(self, *args):
        mm = self._manager(dict(
            name='my_port_list',
            description='My port list',
            ports=['80', '443'],
            port_ranges=['8000-8100'],
            port_lists=['other_port_list'],
            state='present',
        ))
        mm.client.get.return_value = dict(code=404, contents='not found')
        mm.client.post.return_value = dict(code=200, contents=load_fixture('load_afm_port_list_module.json'))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['ports'], ['80', '443'])
        self.assertEqual(results['port_ranges'], ['8000-8100'])
        self.assertEqual(results['port_lists'], ['/Common/other_port_list'])
        self.assertEqual(results['description'], 'My port list')
        self.assertEqual(mm.client.post.call_args[0][0], '/mgmt/tm/security/firewall/port-list')
        self.assertEqual(mm.client.post.call_args[1]['data'], dict(
            name='my_port_list',
            partition='Common',
            description='My port list',
            ports=[dict(name='80'), dict(name='443'), dict(name='8000-8100')],
            portLists=['/Common/other_port_list'],
        ))

    def test_create_port_list_in_partition(self, *args):
        mm = self._manager(dict(name='my_port_list', ports=['80'], partition='Foo'))
        mm.client.get.return_value = dict(code=404, contents='not found')
        mm.client.post.return_value = dict(code=201, contents={})

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(mm.client.get.call_args[0][0], '/mgmt/tm/security/firewall/port-list/~Foo~my_port_list')
        self.assertEqual(mm.client.post.call_args[1]['data']['partition'], 'Foo')

    def test_create_port_list_without_entries(self, *args):
        mm = self._manager(dict(name='my_port_list'))
        mm.client.get.return_value = dict(code=404, contents='not found')
        mm.client.post.return_value = dict(code=200, contents={})

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(mm.client.post.call_args[1]['data'], dict(name='my_port_list', partition='Common'))

    def test_create_port_list_check_mode(self, *args):
        mm = self._manager(dict(name='my_port_list', ports=['80'], _ansible_check_mode=True))
        mm.client.get.return_value = dict(code=404, contents='not found')

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertFalse(mm.client.post.called)

    def test_create_port_list_failure(self, *args):
        mm = self._manager(dict(name='my_port_list', ports=['99999']))
        mm.client.get.return_value = dict(code=404, contents='not found')
        mm.client.post.return_value = dict(code=400, contents='invalid port')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid port', err.exception.args[0])

    def test_exists_unexpected_response(self, *args):
        mm = self._manager(dict(name='my_port_list'))
        mm.client.get.return_value = dict(code=503, contents='internal server error')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('internal server error', err.exception.args[0])

    def test_update_port_list(self, *args):
        mm = self._existing(dict(
            name='my_port_list',
            description='changed',
            ports=['80', '8080'],
            port_ranges=[],
            port_lists=['/Common/another'],
        ))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['description'], 'changed')
        self.assertEqual(results['ports'], ['80', '8080'])
        self.assertEqual(results['port_ranges'], [])
        self.assertEqual(results['port_lists'], ['/Common/another'])
        self.assertEqual(mm.client.patch.call_args[0][0], LIST_URI)
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(
            description='changed',
            ports=[dict(name='80'), dict(name='8080')],
            portLists=['/Common/another'],
        ))

    def test_update_ports_keeps_existing_ranges(self, *args):
        mm = self._existing(dict(name='my_port_list', ports=['80', '8080']))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertNotIn('port_ranges', results)
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(
            ports=[dict(name='80'), dict(name='8080'), dict(name='8000-8100')],
        ))

    def test_update_ranges_keeps_existing_ports(self, *args):
        mm = self._existing(dict(name='my_port_list', port_ranges=['9000-9100']))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertNotIn('ports', results)
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(
            ports=[dict(name='80'), dict(name='443'), dict(name='9000-9100')],
        ))

    def test_update_clear_ranges_keeps_existing_ports(self, *args):
        mm = self._existing(dict(name='my_port_list', port_ranges=[]))

        mm.exec_module()

        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(ports=[dict(name='80'), dict(name='443')]))

    def test_update_description_only_does_not_send_ports(self, *args):
        mm = self._existing(dict(name='my_port_list', description='changed'))

        mm.exec_module()

        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(description='changed'))

    def test_update_port_list_idempotent(self, *args):
        mm = self._existing(dict(
            name='my_port_list',
            description='My port list',
            ports=['443', '80'],
            port_ranges=['8000-8100'],
            port_lists=['other_port_list'],
        ))

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.patch.called)
        self.assertFalse(mm.client.post.called)

    def test_update_with_only_name_is_idempotent(self, *args):
        mm = self._existing(dict(name='my_port_list'))

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.patch.called)

    def test_update_remove_all_entries(self, *args):
        mm = self._existing(dict(name='my_port_list', description='', ports=[], port_ranges=[], port_lists=[]))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(description='', ports=[], portLists=[]))

    def test_update_port_list_check_mode(self, *args):
        mm = self._existing(dict(name='my_port_list', ports=['9999'], _ansible_check_mode=True))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertFalse(mm.client.patch.called)

    def test_update_port_list_failure(self, *args):
        mm = self._existing(dict(name='my_port_list', ports=['9999']))
        mm.client.patch.return_value = dict(code=400, contents='invalid port')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid port', err.exception.args[0])

    def test_update_read_failure(self, *args):
        mm = self._manager(dict(name='my_port_list', ports=['9999']))
        mm.exists = Mock(return_value=True)
        mm.client.get.return_value = dict(code=500, contents='read failed')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('read failed', err.exception.args[0])

    def test_remove_port_list(self, *args):
        mm = self._manager(dict(name='my_port_list', state='absent'))
        mm.client.get.side_effect = [
            dict(code=200, contents=load_fixture('load_afm_port_list_module.json')),
            dict(code=404, contents='not found'),
        ]
        mm.client.delete.return_value = dict(code=200, contents={})

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(mm.client.delete.call_args[0][0], LIST_URI)

    def test_remove_port_list_idempotent(self, *args):
        mm = self._manager(dict(name='my_port_list', state='absent'))
        mm.client.get.return_value = dict(code=404, contents='not found')

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.delete.called)

    def test_remove_port_list_check_mode(self, *args):
        mm = self._existing(dict(name='my_port_list', state='absent', _ansible_check_mode=True))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertFalse(mm.client.delete.called)

    def test_remove_port_list_failure(self, *args):
        mm = self._existing(dict(name='my_port_list', state='absent'))
        mm.client.delete.return_value = dict(code=400, contents='port list is in use')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('in use', err.exception.args[0])

    def test_remove_port_list_still_exists(self, *args):
        mm = self._existing(dict(name='my_port_list', state='absent'))
        mm.client.delete.return_value = dict(code=200, contents={})

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('Failed to delete', err.exception.args[0])

    def test_announce_deprecations(self, *args):
        mm = self._manager(dict(name='my_port_list'))
        result = {'__warnings': [dict(msg='old option', version='9.9.9')]}

        mm._announce_deprecations(result)

        mm.client.module.deprecate.assert_called_once_with(msg='old option', version='9.9.9')
        self.assertNotIn('__warnings', result)

    def test_main_success(self, *args):
        set_module_args(dict(name='my_port_list', ports=['80']))

        with patch.object(bigip_afm_port_list, 'Connection'), \
                patch.object(bigip_afm_port_list.ModuleManager, 'exec_module') as exec_module:
            exec_module.return_value = dict(changed=True)
            with self.assertRaises(AnsibleExitJson) as result:
                bigip_afm_port_list.main()

        self.assertTrue(result.exception.args[0]['changed'])

    def test_main_failure(self, *args):
        set_module_args(dict(name='my_port_list', ports=['80']))

        with patch.object(bigip_afm_port_list, 'Connection'), \
                patch.object(bigip_afm_port_list.ModuleManager, 'exec_module') as exec_module:
            exec_module.side_effect = F5ModuleError('boom')
            with self.assertRaises(AnsibleFailJson) as result:
                bigip_afm_port_list.main()

        self.assertEqual(result.exception.args[0]['msg'], 'boom')
