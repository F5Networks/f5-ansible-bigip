# -*- coding: utf-8 -*-
#
# Copyright: (c) 2026, F5 Networks Inc.
# GNU General Public License v3.0 (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import (absolute_import, division, print_function)
__metaclass__ = type

import json
import os

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.f5networks.f5_bigip.plugins.modules import bigip_afm_rule_list
from ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_afm_rule_list import (
    ApiParameters, ArgumentSpec, Difference, ModuleManager, ModuleParameters, ReportableChanges,
    UsableChanges, build_rule_payload, diff_rule, normalize_api_rule, normalize_module_rule, to_names
)
from ansible_collections.f5networks.f5_bigip.plugins.module_utils.common import F5ModuleError
from ansible_collections.f5networks.f5_bigip.tests.compat import unittest
from ansible_collections.f5networks.f5_bigip.tests.compat.mock import Mock, MagicMock, patch
from ansible_collections.f5networks.f5_bigip.tests.modules.utils import (
    set_module_args, fail_json, exit_json, AnsibleExitJson, AnsibleFailJson
)


fixture_path = os.path.join(os.path.dirname(__file__), 'fixtures')
fixture_data = {}

LIST_URI = '/mgmt/tm/security/firewall/rule-list/~Common~my_rule_list'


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


def device_get(rule_list='load_afm_rule_list_module.json', rules='load_afm_rule_list_rules.json'):
    def get(uri, **kwargs):
        if uri.endswith('/rules'):
            return dict(code=200, contents=load_fixture(rules))
        return dict(code=200, contents=load_fixture(rule_list))
    return get


def matching_rules():
    """Task rules that are the same as the rules in load_afm_rule_list_rules.json."""
    return [
        dict(
            name='allow_web', action='accept', description='Allow web traffic', ip_protocol='tcp', log=True,
            status='enabled', source=dict(addresses=['10.1.1.0/24']), destination=dict(ports=['80', '443'])
        ),
        dict(name='block_bad', action='drop', source=dict(address_lists=['bad_hosts'], vlans=['external'])),
        dict(name='allow_dns', action='accept', ip_protocol='udp', destination=dict(ports=['53'])),
    ]


class TestRuleHelpers(unittest.TestCase):
    def test_normalize_module_rule(self):
        rule = dict(
            name='allow_web', state=None, action='accept', description=None, ip_protocol='tcp', log=False,
            status=None,
            source=dict(addresses=['10.1.1.0/24'], address_lists=['bad_hosts', '/Foo/other'], ports=None,
                        port_lists=['web_ports'], vlans=['external']),
            destination=dict(addresses=[], address_lists=None, ports=['80'], port_lists=None),
        )

        self.assertEqual(normalize_module_rule(rule, 'Bar'), dict(
            name='allow_web', state='present', action='accept', ip_protocol='tcp', log='no',
            source=dict(
                addresses=['10.1.1.0/24'], address_lists=['/Bar/bad_hosts', '/Foo/other'],
                port_lists=['/Bar/web_ports'], vlans=['/Bar/external'],
            ),
            destination=dict(addresses=[], ports=['80']),
        ))

    def test_normalize_module_rule_minimal(self):
        rule = dict(name='block_all', state='absent', source=dict(addresses=None), destination=None)

        self.assertEqual(normalize_module_rule(rule, 'Common'), dict(name='block_all', state='absent'))

    def test_normalize_module_rule_log_true(self):
        self.assertEqual(normalize_module_rule(dict(name='r', log=True), 'Common')['log'], 'yes')

    def test_to_names(self):
        values = [
            'plain',
            {'name': 'with_path', 'fullPath': '/Common/with_path'},
            {'name': 'with_partition', 'partition': 'Foo'},
            {'name': 'bare'},
        ]

        self.assertEqual(to_names(values), ['plain', '/Common/with_path', '/Foo/with_partition', 'bare'])

    def test_normalize_api_rule(self):
        rules = load_fixture('load_afm_rule_list_rules.json')['items']

        self.assertEqual(normalize_api_rule(rules[0]), dict(
            name='allow_web', action='accept', description='Allow web traffic', ip_protocol='tcp', log='yes',
            status='enabled', source=dict(addresses=['10.1.1.0/24']), destination=dict(ports=['80', '443']),
        ))
        self.assertEqual(normalize_api_rule(rules[1]), dict(
            name='block_bad', action='drop', ip_protocol='any', log='no', status='enabled',
            source=dict(address_lists=['/Common/bad_hosts'], vlans=['/Common/external']),
        ))
        self.assertEqual(normalize_api_rule(rules[2]), dict(
            name='allow_dns', action='accept', ip_protocol='udp', destination=dict(ports=['53']),
        ))

    def test_normalize_api_rule_without_options(self):
        self.assertEqual(normalize_api_rule(dict(name='bare')), dict(name='bare'))

    def test_diff_rule_no_change(self):
        have = normalize_api_rule(load_fixture('load_afm_rule_list_rules.json')['items'][0])
        want = normalize_module_rule(matching_rules()[0], 'Common')

        self.assertEqual(diff_rule(want, have), {})

    def test_diff_rule_ignores_order_of_lists(self):
        have = normalize_api_rule(load_fixture('load_afm_rule_list_rules.json')['items'][0])
        want = normalize_module_rule(dict(name='allow_web', destination=dict(ports=['443', '80'])), 'Common')

        self.assertEqual(diff_rule(want, have), {})

    def test_diff_rule_uses_device_defaults_for_missing_options(self):
        have = normalize_api_rule(load_fixture('load_afm_rule_list_rules.json')['items'][2])
        want = normalize_module_rule(dict(name='allow_dns', log=False, status='enabled', ip_protocol='udp'), 'Common')

        self.assertEqual(diff_rule(want, have), {})

    def test_diff_rule_empty_description_is_no_change_when_unset(self):
        have = normalize_api_rule(load_fixture('load_afm_rule_list_rules.json')['items'][2])
        want = normalize_module_rule(dict(name='allow_dns', description=''), 'Common')

        self.assertEqual(diff_rule(want, have), {})

    def test_diff_rule_empty_list_is_no_change_when_unset(self):
        have = normalize_api_rule(load_fixture('load_afm_rule_list_rules.json')['items'][2])
        want = normalize_module_rule(dict(name='allow_dns', source=dict(addresses=[])), 'Common')

        self.assertEqual(diff_rule(want, have), {})

    def test_diff_rule_changes(self):
        have = normalize_api_rule(load_fixture('load_afm_rule_list_rules.json')['items'][0])
        want = normalize_module_rule(dict(
            name='allow_web', action='reject', description='', ip_protocol='udp', log=False, status='disabled',
            source=dict(addresses=[]), destination=dict(ports=['8080']),
        ), 'Common')

        self.assertEqual(diff_rule(want, have), dict(
            action='reject', description='', ip_protocol='udp', log='no', status='disabled',
            source=dict(addresses=[]), destination=dict(ports=['8080']),
        ))

    def test_build_rule_payload_scalars(self):
        payload = build_rule_payload({}, {}, dict(action='drop', ip_protocol='tcp', log='yes'))

        self.assertEqual(payload, dict(action='drop', ipProtocol='tcp', log='yes'))

    def test_build_rule_payload_keeps_unchanged_values_of_changed_side(self):
        have = normalize_api_rule(load_fixture('load_afm_rule_list_rules.json')['items'][1])
        want = normalize_module_rule(dict(name='block_bad', source=dict(addresses=['10.9.9.9'])), 'Common')

        payload = build_rule_payload(want, have, diff_rule(want, have))

        self.assertEqual(payload, dict(source=dict(
            addresses=[dict(name='10.9.9.9')], addressLists=['/Common/bad_hosts'], vlans=['/Common/external'],
        )))

    def test_build_rule_payload_leaves_out_unchanged_sides(self):
        have = normalize_api_rule(load_fixture('load_afm_rule_list_rules.json')['items'][0])
        want = normalize_module_rule(dict(name='allow_web', action='drop'), 'Common')

        self.assertEqual(build_rule_payload(want, have, diff_rule(want, have)), dict(action='drop'))


class TestParameters(unittest.TestCase):
    def test_module_parameters(self):
        p = ModuleParameters(params=dict(
            name='my_rule_list', description='My rule list', partition='Foo',
            rules=[dict(name='allow_web', action='accept'), dict(name='block_all', action='drop')],
            purge_rules=True,
        ))

        self.assertEqual(p.name, 'my_rule_list')
        self.assertEqual(p.description, 'My rule list')
        self.assertEqual(p.partition, 'Foo')
        self.assertTrue(p.purge_rules)
        self.assertEqual([rule['name'] for rule in p.rules], ['allow_web', 'block_all'])

    def test_module_parameters_without_rules(self):
        self.assertIsNone(ModuleParameters(params=dict(name='my_rule_list')).rules)

    def test_module_parameters_reject_duplicate_rule_names(self):
        p = ModuleParameters(params=dict(name='my_rule_list', rules=[dict(name='r1'), dict(name='r1')]))

        with self.assertRaises(F5ModuleError) as err:
            p.rules

        self.assertIn("'r1' is listed more than once", err.exception.args[0])

    def test_api_parameters(self):
        p = ApiParameters(params=load_fixture('load_afm_rule_list_module.json'))

        self.assertEqual(p.full_path, '/Common/my_rule_list')
        self.assertEqual(p.description, 'My rule list')

    def test_api_parameters_minimal(self):
        self.assertIsNone(ApiParameters(params=load_fixture('load_afm_rule_list_minimal.json')).description)

    def test_usable_changes_api_payload(self):
        self.assertEqual(UsableChanges(params=dict(description='foo')).api_params(), dict(description='foo'))
        self.assertEqual(UsableChanges().api_params(), {})

    def test_reportable_changes(self):
        self.assertEqual(ReportableChanges(params=dict(description='foo')).to_return(), dict(description='foo'))

    def test_argument_spec(self):
        spec = ArgumentSpec().argument_spec

        self.assertTrue(spec['name']['required'])
        self.assertEqual(spec['state']['choices'], ['present', 'absent'])
        self.assertEqual(spec['partition']['default'], 'Common')
        self.assertFalse(spec['purge_rules']['default'])
        rule = spec['rules']['options']
        self.assertTrue(rule['name']['required'])
        self.assertEqual(rule['action']['choices'], ['accept', 'accept-decisively', 'drop', 'reject'])
        self.assertIn('vlans', rule['source']['options'])
        self.assertNotIn('vlans', rule['destination']['options'])


class TestDifference(unittest.TestCase):
    def setUp(self):
        self.have = ApiParameters(params=load_fixture('load_afm_rule_list_module.json'))

    def test_description(self):
        self.assertIsNone(Difference(ModuleParameters(params=dict(description='My rule list')), self.have).compare('description'))
        self.assertEqual(
            Difference(ModuleParameters(params=dict(description='changed')), self.have).compare('description'), 'changed'
        )
        self.assertIsNone(Difference(ModuleParameters(params=dict(name='x')), self.have).compare('description'))

    def test_empty_description_removes_description(self):
        self.assertEqual(Difference(ModuleParameters(params=dict(description='')), self.have).compare('description'), '')

    def test_empty_description_on_rule_list_without_description_is_no_change(self):
        have = ApiParameters(params=load_fixture('load_afm_rule_list_minimal.json'))

        self.assertIsNone(Difference(ModuleParameters(params=dict(description='')), have).compare('description'))

    def test_default_comparison_for_other_parameters(self):
        want = ModuleParameters(params=dict(name='my_rule_list'))

        self.assertIsNone(Difference(want, self.have).compare('name'))
        self.assertEqual(Difference(want, ApiParameters(params=dict(name='other'))).compare('name'), 'my_rule_list')


class TestManager(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_afm_rule_list.send_teem')
        self.m1 = self.p1.start()
        self.m1.return_value = True
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_afm_rule_list.F5Client')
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
        mm.client.get.side_effect = device_get()
        mm.client.post.return_value = dict(code=200, contents={})
        mm.client.patch.return_value = dict(code=200, contents={})
        mm.client.delete.return_value = dict(code=200, contents={})
        return mm

    def _missing(self, args):
        mm = self._manager(args)
        mm.client.get.return_value = dict(code=404, contents='not found')
        mm.client.post.return_value = dict(code=200, contents={})
        return mm

    def test_create_rule_list(self, *args):
        mm = self._missing(dict(name='my_rule_list', description='My rule list'))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['description'], 'My rule list')
        self.assertNotIn('rules', results)
        self.assertEqual(mm.client.post.call_count, 1)
        self.assertEqual(mm.client.post.call_args[0][0], '/mgmt/tm/security/firewall/rule-list')
        self.assertEqual(
            mm.client.post.call_args[1]['data'], dict(name='my_rule_list', partition='Common', description='My rule list')
        )

    def test_create_rule_list_in_partition(self, *args):
        mm = self._missing(dict(name='my_rule_list', partition='Foo'))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(mm.client.get.call_args[0][0], '/mgmt/tm/security/firewall/rule-list/~Foo~my_rule_list')
        self.assertEqual(mm.client.post.call_args[1]['data'], dict(name='my_rule_list', partition='Foo'))

    def test_create_rule_list_with_rules(self, *args):
        mm = self._missing(dict(
            name='my_rule_list',
            rules=[
                dict(name='allow_web', action='accept', ip_protocol='tcp', log=True,
                     source=dict(addresses=['10.1.1.0/24']), destination=dict(ports=['80', '443'])),
                dict(name='block_bad', action='drop', source=dict(address_lists=['bad_hosts'])),
                dict(name='ignored', state='absent'),
            ],
        ))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['rules'], [dict(name='allow_web', change='created'), dict(name='block_bad', change='created')])
        calls = mm.client.post.call_args_list
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[1][0][0], LIST_URI + '/rules')
        self.assertEqual(calls[1][1]['data'], dict(
            name='allow_web', action='accept', ipProtocol='tcp', log='yes', placeAfter='last',
            source=dict(addresses=[dict(name='10.1.1.0/24')]),
            destination=dict(ports=[dict(name='80'), dict(name='443')]),
        ))
        self.assertEqual(calls[2][1]['data'], dict(
            name='block_bad', action='drop', placeAfter='allow_web',
            source=dict(addressLists=['/Common/bad_hosts']),
        ))

    def test_create_rule_list_check_mode(self, *args):
        mm = self._missing(dict(name='my_rule_list', rules=[dict(name='allow_web', action='accept')], _ansible_check_mode=True))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['rules'], [dict(name='allow_web', change='created')])
        self.assertFalse(mm.client.post.called)

    def test_create_rule_list_failure(self, *args):
        mm = self._missing(dict(name='my_rule_list', rules=[dict(name='allow_web', action='accept')]))
        mm.client.post.return_value = dict(code=400, contents='invalid rule list')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid rule list', err.exception.args[0])
        self.assertEqual(mm.client.post.call_count, 1)

    def test_create_rule_failure(self, *args):
        mm = self._missing(dict(name='my_rule_list', rules=[dict(name='allow_web', action='accept')]))
        mm.client.post.side_effect = [dict(code=200, contents={}), dict(code=400, contents='invalid rule')]

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid rule', err.exception.args[0])

    def test_exists_unexpected_response(self, *args):
        mm = self._manager(dict(name='my_rule_list'))
        mm.client.get.return_value = dict(code=503, contents='internal server error')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('internal server error', err.exception.args[0])

    def test_update_description(self, *args):
        mm = self._existing(dict(name='my_rule_list', description='changed'))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['description'], 'changed')
        self.assertNotIn('rules', results)
        self.assertEqual(mm.client.patch.call_args[0][0], LIST_URI)
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(description='changed'))

    def test_update_idempotent(self, *args):
        mm = self._existing(dict(name='my_rule_list', description='My rule list', rules=matching_rules()))

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertNotIn('rules', results)
        self.assertFalse(mm.client.patch.called)
        self.assertFalse(mm.client.post.called)
        self.assertFalse(mm.client.delete.called)

    def test_update_with_only_name_is_idempotent(self, *args):
        mm = self._existing(dict(name='my_rule_list'))

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.patch.called)

    def test_update_rule(self, *args):
        rules = matching_rules()
        rules[1]['action'] = 'reject'
        rules[1]['status'] = 'disabled'
        mm = self._existing(dict(name='my_rule_list', rules=rules))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['rules'], [dict(name='block_bad', change='updated')])
        self.assertEqual(mm.client.patch.call_count, 1)
        self.assertEqual(mm.client.patch.call_args[0][0], LIST_URI + '/rules/block_bad')
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(action='reject', status='disabled'))

    def test_update_rule_source_keeps_unchanged_values(self, *args):
        rules = matching_rules()
        rules[1]['source'] = dict(addresses=['10.9.9.9'])
        mm = self._existing(dict(name='my_rule_list', rules=rules))

        mm.exec_module()

        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(source=dict(
            addresses=[dict(name='10.9.9.9')], addressLists=['/Common/bad_hosts'], vlans=['/Common/external'],
        )))

    def test_update_clear_rule_list_values(self, *args):
        mm = self._existing(dict(name='my_rule_list', rules=[dict(name='allow_web', destination=dict(ports=[]))]))

        mm.exec_module()

        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(destination=dict(ports=[])))

    def test_update_adds_rule_after_previous_listed_rule(self, *args):
        rules = matching_rules()
        rules.insert(1, dict(name='allow_ssh', action='accept', ip_protocol='tcp', destination=dict(ports=['22'])))
        mm = self._existing(dict(name='my_rule_list', rules=rules))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['rules'], [dict(name='allow_ssh', change='created')])
        self.assertEqual(mm.client.post.call_args[0][0], LIST_URI + '/rules')
        self.assertEqual(mm.client.post.call_args[1]['data'], dict(
            name='allow_ssh', action='accept', ipProtocol='tcp', placeAfter='allow_web',
            destination=dict(ports=[dict(name='22')]),
        ))
        self.assertFalse(mm.client.patch.called)

    def test_update_adds_first_listed_rule_at_the_end(self, *args):
        mm = self._existing(dict(name='my_rule_list', rules=[dict(name='new_rule', action='drop')]))

        mm.exec_module()

        self.assertEqual(mm.client.post.call_args[1]['data'], dict(name='new_rule', action='drop', placeAfter='last'))
        self.assertFalse(mm.client.patch.called)

    def test_update_removes_rule(self, *args):
        mm = self._existing(dict(name='my_rule_list', rules=[dict(name='allow_dns', state='absent')]))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['rules'], [dict(name='allow_dns', change='removed')])
        self.assertEqual(mm.client.delete.call_args[0][0], LIST_URI + '/rules/allow_dns')

    def test_update_removing_missing_rule_is_idempotent(self, *args):
        mm = self._existing(dict(name='my_rule_list', rules=[dict(name='not_there', state='absent')]))

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.delete.called)

    def test_update_unlisted_rules_are_kept_by_default(self, *args):
        mm = self._existing(dict(name='my_rule_list', rules=[matching_rules()[0]]))

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.delete.called)

    def test_update_purge_unlisted_rules(self, *args):
        mm = self._existing(dict(name='my_rule_list', purge_rules=True, rules=[matching_rules()[0]]))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(
            results['rules'], [dict(name='block_bad', change='removed'), dict(name='allow_dns', change='removed')]
        )
        self.assertEqual(
            [call[0][0] for call in mm.client.delete.call_args_list],
            [LIST_URI + '/rules/block_bad', LIST_URI + '/rules/allow_dns'],
        )

    def test_update_purge_does_nothing_when_rules_not_specified(self, *args):
        mm = self._existing(dict(name='my_rule_list', purge_rules=True))

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.delete.called)

    def test_update_purge_with_all_rules_listed_is_idempotent(self, *args):
        mm = self._existing(dict(name='my_rule_list', purge_rules=True, rules=matching_rules()))

        self.assertFalse(mm.exec_module()['changed'])

    def test_update_moves_rules_into_listed_order(self, *args):
        rules = matching_rules()
        rules = [rules[2], rules[0], rules[1]]
        mm = self._existing(dict(name='my_rule_list', rules=rules))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['rules'], [dict(name='allow_web', change='moved'), dict(name='block_bad', change='moved')])
        self.assertEqual(
            [(call[0][0], call[1]['data']) for call in mm.client.patch.call_args_list],
            [
                (LIST_URI + '/rules/allow_web', dict(placeAfter='allow_dns')),
                (LIST_URI + '/rules/block_bad', dict(placeAfter='allow_web')),
            ],
        )

    def test_update_moves_only_rules_that_are_out_of_order(self, *args):
        rules = matching_rules()
        rules = [rules[2], rules[1], rules[0]]
        mm = self._existing(dict(name='my_rule_list', rules=rules))

        results = mm.exec_module()

        self.assertEqual(results['rules'], [dict(name='block_bad', change='moved'), dict(name='allow_web', change='moved')])
        self.assertEqual(
            [(call[0][0], call[1]['data']) for call in mm.client.patch.call_args_list],
            [
                (LIST_URI + '/rules/block_bad', dict(placeAfter='allow_dns')),
                (LIST_URI + '/rules/allow_web', dict(placeAfter='block_bad')),
            ],
        )

    def test_update_listed_subset_in_device_order_is_idempotent(self, *args):
        rules = matching_rules()

        self.assertFalse(self._existing(dict(name='my_rule_list', rules=[rules[0], rules[2]])).exec_module()['changed'])

    def test_update_rule_list_and_rule_changes_together(self, *args):
        mm = self._existing(dict(
            name='my_rule_list', description='changed', rules=[dict(name='allow_dns', action='drop')]
        ))

        results = mm.exec_module()

        self.assertEqual(results['description'], 'changed')
        self.assertEqual(results['rules'], [dict(name='allow_dns', change='updated')])
        self.assertEqual(
            [call[0][0] for call in mm.client.patch.call_args_list],
            [LIST_URI, LIST_URI + '/rules/allow_dns'],
        )

    def test_update_on_rule_list_without_rules(self, *args):
        mm = self._existing(dict(name='my_rule_list', rules=[dict(name='allow_web', action='accept')]))
        mm.client.get.side_effect = device_get(rules='load_afm_rule_list_rules_empty.json')

        results = mm.exec_module()

        self.assertEqual(results['rules'], [dict(name='allow_web', change='created')])

    def test_update_check_mode(self, *args):
        rules = matching_rules()
        rules[0]['action'] = 'drop'
        mm = self._existing(dict(
            name='my_rule_list', description='changed', purge_rules=True, rules=rules[:2], _ansible_check_mode=True
        ))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(
            results['rules'], [dict(name='allow_dns', change='removed'), dict(name='allow_web', change='updated')]
        )
        self.assertFalse(mm.client.patch.called)
        self.assertFalse(mm.client.post.called)
        self.assertFalse(mm.client.delete.called)

    def test_update_rule_list_failure(self, *args):
        mm = self._existing(dict(name='my_rule_list', description='changed'))
        mm.client.patch.return_value = dict(code=400, contents='invalid description')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid description', err.exception.args[0])

    def test_update_read_rule_list_failure(self, *args):
        mm = self._manager(dict(name='my_rule_list'))
        mm.exists = Mock(return_value=True)
        mm.client.get.return_value = dict(code=500, contents='read failed')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('read failed', err.exception.args[0])

    def test_update_read_rules_failure(self, *args):
        mm = self._existing(dict(name='my_rule_list'))
        mm.client.get.side_effect = lambda uri, **kwargs: (
            dict(code=500, contents='rules failed') if uri.endswith('/rules')
            else dict(code=200, contents=load_fixture('load_afm_rule_list_module.json'))
        )

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('rules failed', err.exception.args[0])

    def test_update_rule_failure(self, *args):
        mm = self._existing(dict(name='my_rule_list', rules=[dict(name='allow_dns', action='drop')]))
        mm.client.patch.return_value = dict(code=400, contents='invalid rule')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid rule', err.exception.args[0])

    def test_move_rule_failure(self, *args):
        rules = matching_rules()
        mm = self._existing(dict(name='my_rule_list', rules=[rules[2], rules[0]]))
        mm.client.patch.return_value = dict(code=400, contents='cannot move')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('cannot move', err.exception.args[0])

    def test_delete_rule_failure(self, *args):
        mm = self._existing(dict(name='my_rule_list', rules=[dict(name='allow_dns', state='absent')]))
        mm.client.delete.return_value = dict(code=400, contents='cannot delete rule')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('cannot delete rule', err.exception.args[0])

    def test_duplicate_rule_names(self, *args):
        mm = self._existing(dict(name='my_rule_list', rules=[dict(name='r1'), dict(name='r1')]))

        with self.assertRaises(F5ModuleError):
            mm.exec_module()

        self.assertFalse(mm.client.patch.called)

    def test_remove_rule_list(self, *args):
        mm = self._manager(dict(name='my_rule_list', state='absent'))
        mm.client.get.side_effect = [
            dict(code=200, contents=load_fixture('load_afm_rule_list_module.json')),
            dict(code=404, contents='not found'),
        ]
        mm.client.delete.return_value = dict(code=200, contents={})

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(mm.client.delete.call_args[0][0], LIST_URI)

    def test_remove_rule_list_idempotent(self, *args):
        mm = self._manager(dict(name='my_rule_list', state='absent'))
        mm.client.get.return_value = dict(code=404, contents='not found')

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.delete.called)

    def test_remove_rule_list_check_mode(self, *args):
        mm = self._existing(dict(name='my_rule_list', state='absent', _ansible_check_mode=True))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertFalse(mm.client.delete.called)

    def test_remove_rule_list_failure(self, *args):
        mm = self._existing(dict(name='my_rule_list', state='absent'))
        mm.client.delete.return_value = dict(code=400, contents='rule list is in use')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('in use', err.exception.args[0])

    def test_remove_rule_list_still_exists(self, *args):
        mm = self._existing(dict(name='my_rule_list', state='absent'))

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('Failed to delete', err.exception.args[0])

    def test_announce_deprecations(self, *args):
        mm = self._manager(dict(name='my_rule_list'))
        result = {'__warnings': [dict(msg='old option', version='9.9.9')]}

        mm._announce_deprecations(result)

        mm.client.module.deprecate.assert_called_once_with(msg='old option', version='9.9.9')
        self.assertNotIn('__warnings', result)

    def test_main_success(self, *args):
        set_module_args(dict(name='my_rule_list'))

        with patch.object(bigip_afm_rule_list, 'Connection'), \
                patch.object(bigip_afm_rule_list.ModuleManager, 'exec_module') as exec_module:
            exec_module.return_value = dict(changed=True)
            with self.assertRaises(AnsibleExitJson) as result:
                bigip_afm_rule_list.main()

        self.assertTrue(result.exception.args[0]['changed'])

    def test_main_failure(self, *args):
        set_module_args(dict(name='my_rule_list'))

        with patch.object(bigip_afm_rule_list, 'Connection'), \
                patch.object(bigip_afm_rule_list.ModuleManager, 'exec_module') as exec_module:
            exec_module.side_effect = F5ModuleError('boom')
            with self.assertRaises(AnsibleFailJson) as result:
                bigip_afm_rule_list.main()

        self.assertEqual(result.exception.args[0]['msg'], 'boom')
