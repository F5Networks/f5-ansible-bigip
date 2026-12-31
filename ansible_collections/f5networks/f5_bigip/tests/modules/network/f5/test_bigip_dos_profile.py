# -*- coding: utf-8 -*-
#
# Copyright: (c) 2026, F5 Networks Inc.
# GNU General Public License v3.0 (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import (absolute_import, division, print_function)
__metaclass__ = type

import copy
import json
import os

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.f5networks.f5_bigip.plugins.modules import bigip_dos_profile
from ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_dos_profile import (
    ApiParameters, ArgumentSpec, Difference, ModuleManager, ModuleParameters, ReportableChanges, UsableChanges,
    build_application_payload, build_vector_payload, diff_application, diff_vector, normalize_api_application,
    normalize_api_vector, normalize_module_application, normalize_module_vector
)
from ansible_collections.f5networks.f5_bigip.plugins.module_utils.common import F5ModuleError
from ansible_collections.f5networks.f5_bigip.tests.compat import unittest
from ansible_collections.f5networks.f5_bigip.tests.compat.mock import Mock, MagicMock, patch
from ansible_collections.f5networks.f5_bigip.tests.modules.utils import (
    set_module_args, fail_json, exit_json, AnsibleExitJson, AnsibleFailJson
)


fixture_path = os.path.join(os.path.dirname(__file__), 'fixtures')
fixture_data = {}

PROFILE_URI = '/mgmt/tm/security/dos/profile/~Common~my_dos_profile'
NETWORK_URI = PROFILE_URI + '/dos-network/my_dos_profile'
DNS_URI = PROFILE_URI + '/protocol-dns/my_dos_profile'
SIP_URI = PROFILE_URI + '/protocol-sip/my_dos_profile'
APPLICATION_URI = PROFILE_URI + '/application/my_dos_profile'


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


def device_get(profile='load_dos_profile_module.json', network='load_dos_profile_network.json',
               dns='load_dos_profile_dns.json', sip='load_dos_profile_sip.json',
               application='load_dos_profile_application.json'):
    """Answers reads of a profile and of its containers, None for a fixture stands for a missing container."""
    containers = {
        '/dos-network/my_dos_profile': network,
        '/protocol-dns/my_dos_profile': dns,
        '/protocol-sip/my_dos_profile': sip,
        '/application/my_dos_profile': application,
    }

    def get(uri, **kwargs):
        for suffix, fixture in containers.items():
            if uri.endswith(suffix):
                if fixture is None:
                    return dict(code=404, contents='not found')
                return dict(code=200, contents=copy.deepcopy(load_fixture(fixture)))
        return dict(code=200, contents=copy.deepcopy(load_fixture(profile)))
    return get


def matching_args():
    """Task options that are the same as the settings in the load_dos_profile_*.json fixtures."""
    return dict(
        name='my_dos_profile',
        description='My DoS profile',
        threshold_sensitivity='high',
        application=dict(rtbh_enable=True, rtbh_duration=600, single_page_application=True, trigger_irule=False),
        network_vectors=[
            dict(name='tcp-syn-flood', state='mitigate', threshold_mode='manual', detection_threshold_eps='2000',
                 mitigation_threshold_eps='5000', bad_actor_detection=True, auto_blacklist=False,
                 attack_floor='infinite', attack_ceiling='infinite'),
            dict(name='udp-flood', state='detect-only', detection_threshold_percent='500'),
        ],
        dns_vectors=[dict(name='aaaa', state='mitigate', detection_threshold_eps='500')],
        sip_vectors=[dict(name='invite', state='learn-only')],
    )


class TestHelpers(unittest.TestCase):
    def test_normalize_module_vector(self):
        vector = dict(
            name='tcp-syn-flood', state=None, threshold_mode='manual', detection_threshold_eps='2000',
            detection_threshold_percent=None, mitigation_threshold_eps='infinite', auto_blacklist=True,
            bad_actor_detection=False, attack_floor=None,
        )

        self.assertEqual(normalize_module_vector(vector), dict(
            name='tcp-syn-flood', state='mitigate', threshold_mode='manual', detection_threshold_eps='2000',
            mitigation_threshold_eps='infinite', auto_blacklist='enabled', bad_actor_detection='disabled',
        ))

    def test_normalize_api_vector(self):
        vectors = load_fixture('load_dos_profile_network.json')['networkAttackVector']

        self.assertEqual(normalize_api_vector(vectors[0]), dict(
            name='tcp-syn-flood', state='mitigate', threshold_mode='manual', detection_threshold_eps='2000',
            mitigation_threshold_eps='5000', auto_blacklist='disabled', bad_actor_detection='enabled',
            attack_floor='infinite', attack_ceiling='infinite',
        ))
        self.assertEqual(normalize_api_vector(vectors[1]), dict(
            name='udp-flood', state='detect-only', detection_threshold_percent='500'
        ))

    def test_diff_vector_no_change(self):
        have = normalize_api_vector(load_fixture('load_dos_profile_network.json')['networkAttackVector'][0])
        want = normalize_module_vector(matching_args()['network_vectors'][0])

        self.assertEqual(diff_vector(want, have), {})

    def test_diff_vector_uses_device_defaults_for_missing_options(self):
        have = normalize_api_vector(load_fixture('load_dos_profile_network.json')['networkAttackVector'][1])
        want = normalize_module_vector(dict(
            name='udp-flood', state='detect-only', threshold_mode='manual', auto_blacklist=False,
            bad_actor_detection=False,
        ))

        self.assertEqual(diff_vector(want, have), {})

    def test_diff_vector_changes(self):
        have = normalize_api_vector(load_fixture('load_dos_profile_network.json')['networkAttackVector'][0])
        want = normalize_module_vector(dict(
            name='tcp-syn-flood', state='detect-only', threshold_mode='fully-automatic', detection_threshold_eps='3000',
            auto_blacklist=True,
        ))

        self.assertEqual(diff_vector(want, have), dict(
            state='detect-only', threshold_mode='fully-automatic', detection_threshold_eps='3000',
            auto_blacklist='enabled',
        ))

    def test_build_vector_payload(self):
        payload = build_vector_payload(dict(
            state='mitigate', threshold_mode='manual', detection_threshold_eps='2000',
            mitigation_threshold_eps='infinite', auto_blacklist='enabled', attack_floor='100',
        ))

        self.assertEqual(payload, dict(
            state='mitigate', thresholdMode='manual', rateThreshold=2000, rateLimit='infinite',
            autoBlacklisting='enabled', floor=100,
        ))

    def test_normalize_module_application(self):
        application = dict(rtbh_enable=True, rtbh_duration=600, scrubbing_enable=None, trigger_irule=False)

        self.assertEqual(
            normalize_module_application(application),
            dict(rtbh_enable='enabled', rtbh_duration='600', trigger_irule='disabled')
        )
        self.assertEqual(normalize_module_application(None), {})

    def test_normalize_api_application(self):
        self.assertEqual(
            normalize_api_application(load_fixture('load_dos_profile_application.json')),
            dict(rtbh_enable='enabled', rtbh_duration='600', single_page_application='enabled', trigger_irule='disabled')
        )

    def test_diff_application_uses_device_defaults_for_missing_options(self):
        have = normalize_api_application(load_fixture('load_dos_profile_application.json'))
        want = normalize_module_application(dict(scrubbing_enable=False, rtbh_duration=600))

        self.assertEqual(diff_application(want, have), {})

    def test_diff_application_changes(self):
        have = normalize_api_application(load_fixture('load_dos_profile_application.json'))
        want = normalize_module_application(dict(rtbh_enable=False, rtbh_duration=900, scrubbing_enable=True))

        self.assertEqual(
            diff_application(want, have),
            dict(rtbh_enable='disabled', rtbh_duration='900', scrubbing_enable='enabled')
        )

    def test_build_application_payload(self):
        self.assertEqual(
            build_application_payload(dict(rtbh_enable='enabled', rtbh_duration='900', scrubbing_duration='30')),
            dict(rtbhEnable='enabled', rtbhDurationSec=900, scrubbingDurationSec=30)
        )


class TestParameters(unittest.TestCase):
    def test_module_parameters(self):
        p = ModuleParameters(params=dict(
            name='my_dos_profile', description='My DoS profile', threshold_sensitivity='high', partition='Foo',
            application=dict(rtbh_enable=True), network_vectors=[dict(name='tcp-syn-flood')],
        ))

        self.assertEqual(p.name, 'my_dos_profile')
        self.assertEqual(p.description, 'My DoS profile')
        self.assertEqual(p.threshold_sensitivity, 'high')
        self.assertEqual(p.partition, 'Foo')
        self.assertEqual(p.application, dict(rtbh_enable='enabled'))
        self.assertEqual(p.vectors('network_vectors'), [dict(name='tcp-syn-flood', state='mitigate')])

    def test_module_parameters_unset_options_are_none(self):
        p = ModuleParameters(params=dict(name='my_dos_profile'))

        self.assertIsNone(p.application)
        self.assertIsNone(p.vectors('network_vectors'))
        self.assertIsNone(p.vectors('dns_vectors'))
        self.assertIsNone(p.vectors('sip_vectors'))
        self.assertEqual(p.partition, 'Common')

    def test_module_parameters_reject_vector_of_another_family(self):
        p = ModuleParameters(params=dict(name='my_dos_profile', dns_vectors=[dict(name='tcp-syn-flood')]))

        with self.assertRaises(F5ModuleError) as err:
            p.vectors('dns_vectors')

        self.assertIn("'tcp-syn-flood' is not valid for 'dns_vectors'", err.exception.args[0])

    def test_module_parameters_reject_duplicate_vectors(self):
        p = ModuleParameters(params=dict(name='my_dos_profile', sip_vectors=[dict(name='invite'), dict(name='invite')]))

        with self.assertRaises(F5ModuleError) as err:
            p.vectors('sip_vectors')

        self.assertIn("'invite' is listed more than once", err.exception.args[0])

    def test_api_parameters(self):
        p = ApiParameters(params=load_fixture('load_dos_profile_module.json'))

        self.assertEqual(p.full_path, '/Common/my_dos_profile')
        self.assertEqual(p.description, 'My DoS profile')
        self.assertEqual(p.threshold_sensitivity, 'high')

    def test_api_parameters_minimal(self):
        p = ApiParameters(params=load_fixture('load_dos_profile_minimal.json'))

        self.assertIsNone(p.description)
        self.assertIsNone(p.threshold_sensitivity)

    def test_usable_changes_api_payload(self):
        c = UsableChanges(params=dict(description='foo', threshold_sensitivity='low'))

        self.assertEqual(c.api_params(), dict(description='foo', thresholdSensitivity='low'))
        self.assertEqual(UsableChanges().api_params(), {})

    def test_reportable_changes(self):
        c = ReportableChanges(params=dict(description='foo', threshold_sensitivity='low'))

        self.assertEqual(c.to_return(), dict(description='foo', threshold_sensitivity='low'))

    def test_argument_spec(self):
        spec = ArgumentSpec().argument_spec

        self.assertTrue(spec['name']['required'])
        self.assertEqual(spec['state']['choices'], ['present', 'absent'])
        self.assertEqual(spec['threshold_sensitivity']['choices'], ['low', 'medium', 'high'])
        for option in ('network_vectors', 'dns_vectors', 'sip_vectors'):
            vector = spec[option]['options']
            self.assertTrue(vector['name']['required'])
            self.assertEqual(vector['state']['default'], 'mitigate')
            self.assertEqual(vector['threshold_mode']['choices'], ['manual', 'stress-based-mitigation', 'fully-automatic'])
        self.assertEqual(spec['application']['options']['rtbh_duration']['type'], 'int')


class TestDifference(unittest.TestCase):
    def setUp(self):
        self.have = ApiParameters(params=load_fixture('load_dos_profile_module.json'))

    def test_description(self):
        self.assertIsNone(Difference(ModuleParameters(params=dict(description='My DoS profile')), self.have).compare('description'))
        self.assertEqual(
            Difference(ModuleParameters(params=dict(description='changed')), self.have).compare('description'), 'changed'
        )
        self.assertEqual(Difference(ModuleParameters(params=dict(description='')), self.have).compare('description'), '')
        self.assertIsNone(Difference(ModuleParameters(params=dict(name='x')), self.have).compare('description'))

    def test_empty_description_on_profile_without_description_is_no_change(self):
        have = ApiParameters(params=load_fixture('load_dos_profile_minimal.json'))

        self.assertIsNone(Difference(ModuleParameters(params=dict(description='')), have).compare('description'))

    def test_threshold_sensitivity(self):
        def compare(want, have):
            return Difference(
                ModuleParameters(params=dict(threshold_sensitivity=want)), have
            ).compare('threshold_sensitivity')

        self.assertIsNone(compare('high', self.have))
        self.assertEqual(compare('low', self.have), 'low')
        self.assertIsNone(compare(None, self.have))

    def test_threshold_sensitivity_default_is_medium(self):
        have = ApiParameters(params=load_fixture('load_dos_profile_minimal.json'))

        self.assertIsNone(Difference(ModuleParameters(params=dict(threshold_sensitivity='medium')), have).compare('threshold_sensitivity'))
        self.assertEqual(
            Difference(ModuleParameters(params=dict(threshold_sensitivity='high')), have).compare('threshold_sensitivity'), 'high'
        )

    def test_default_comparison_for_other_parameters(self):
        want = ModuleParameters(params=dict(name='my_dos_profile'))

        self.assertIsNone(Difference(want, ApiParameters(params=dict(name='my_dos_profile'))).compare('name'))
        self.assertEqual(Difference(want, ApiParameters(params=dict(name='other'))).compare('name'), 'my_dos_profile')


class TestManager(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_dos_profile.send_teem')
        self.m1 = self.p1.start()
        self.m1.return_value = True
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_dos_profile.F5Client')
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

    def _existing(self, args, **fixtures):
        mm = self._manager(args)
        mm.client.get.side_effect = device_get(**fixtures)
        mm.client.post.return_value = dict(code=200, contents={})
        mm.client.patch.return_value = dict(code=200, contents={})
        mm.client.delete.return_value = dict(code=200, contents={})
        return mm

    def _missing(self, args):
        mm = self._manager(args)
        mm.client.get.return_value = dict(code=404, contents='not found')
        mm.client.post.return_value = dict(code=200, contents={})
        mm.client.patch.return_value = dict(code=200, contents={})
        return mm

    def test_create_profile(self, *args):
        mm = self._missing(dict(name='my_dos_profile', description='My DoS profile', threshold_sensitivity='high'))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['description'], 'My DoS profile')
        self.assertEqual(results['threshold_sensitivity'], 'high')
        self.assertEqual(mm.client.post.call_count, 1)
        self.assertEqual(mm.client.post.call_args[0][0], '/mgmt/tm/security/dos/profile')
        self.assertEqual(mm.client.post.call_args[1]['data'], dict(
            name='my_dos_profile', partition='Common', description='My DoS profile', thresholdSensitivity='high'
        ))
        self.assertFalse(mm.client.patch.called)

    def test_create_profile_in_partition(self, *args):
        mm = self._missing(dict(name='my_dos_profile', partition='Foo'))

        mm.exec_module()

        self.assertEqual(mm.client.get.call_args[0][0], '/mgmt/tm/security/dos/profile/~Foo~my_dos_profile')
        self.assertEqual(mm.client.post.call_args[1]['data'], dict(name='my_dos_profile', partition='Foo'))

    def test_create_profile_with_application_and_vectors(self, *args):
        mm = self._missing(dict(
            name='my_dos_profile',
            application=dict(single_page_application=True, rtbh_enable=True, rtbh_duration=600, trigger_irule=False),
            network_vectors=[
                dict(name='tcp-syn-flood', detection_threshold_eps='2000', bad_actor_detection=True),
                dict(name='udp-flood', state='detect-only'),
                dict(name='tcp-ack-flood', state='disabled'),
            ],
            dns_vectors=[dict(name='aaaa', threshold_mode='manual')],
            sip_vectors=[dict(name='invite', state='learn-only')],
        ))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['application'], dict(single_page_application='enabled', rtbh_enable='enabled', rtbh_duration='600'))
        self.assertEqual(
            results['network_vectors'], [dict(name='tcp-syn-flood', change='created'), dict(name='udp-flood', change='created')]
        )
        self.assertEqual(results['dns_vectors'], [dict(name='aaaa', change='created')])
        self.assertEqual(results['sip_vectors'], [dict(name='invite', change='created')])
        self.assertEqual(
            [(call[0][0], call[1]['data']) for call in mm.client.post.call_args_list],
            [
                ('/mgmt/tm/security/dos/profile', dict(name='my_dos_profile', partition='Common')),
                (PROFILE_URI + '/application/', dict(
                    name='my_dos_profile', singlePageApplication='enabled', rtbhEnable='enabled', rtbhDurationSec=600
                )),
                (PROFILE_URI + '/dos-network/', dict(name='my_dos_profile')),
                (PROFILE_URI + '/protocol-dns/', dict(name='my_dos_profile')),
                (PROFILE_URI + '/protocol-sip/', dict(name='my_dos_profile')),
            ],
        )
        self.assertEqual(
            [(call[0][0], call[1]['data']) for call in mm.client.patch.call_args_list],
            [
                (NETWORK_URI, dict(networkAttackVector=[
                    dict(name='tcp-syn-flood', state='mitigate', rateThreshold=2000, badActor='enabled'),
                    dict(name='udp-flood', state='detect-only'),
                ])),
                (DNS_URI, dict(dnsQueryVector=[dict(name='aaaa', state='mitigate', thresholdMode='manual')])),
                (SIP_URI, dict(sipAttackVector=[dict(name='invite', state='learn-only')])),
            ],
        )

    def test_create_profile_with_only_disabled_vectors_creates_no_containers(self, *args):
        mm = self._missing(dict(name='my_dos_profile', network_vectors=[dict(name='udp-flood', state='disabled')]))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertNotIn('network_vectors', results)
        self.assertEqual(mm.client.post.call_count, 1)
        self.assertFalse(mm.client.patch.called)

    def test_create_profile_check_mode(self, *args):
        mm = self._missing(dict(
            name='my_dos_profile', network_vectors=[dict(name='udp-flood')], _ansible_check_mode=True
        ))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['network_vectors'], [dict(name='udp-flood', change='created')])
        self.assertFalse(mm.client.post.called)
        self.assertFalse(mm.client.patch.called)

    def test_create_profile_failure(self, *args):
        mm = self._missing(dict(name='my_dos_profile', network_vectors=[dict(name='udp-flood')]))
        mm.client.post.return_value = dict(code=400, contents='invalid profile')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid profile', err.exception.args[0])
        self.assertEqual(mm.client.post.call_count, 1)

    def test_create_container_failure(self, *args):
        mm = self._missing(dict(name='my_dos_profile', network_vectors=[dict(name='udp-flood')]))
        mm.client.post.side_effect = [dict(code=200, contents={}), dict(code=400, contents='invalid container')]

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid container', err.exception.args[0])

    def test_create_with_invalid_vector_name(self, *args):
        mm = self._missing(dict(name='my_dos_profile', network_vectors=[dict(name='not-a-vector')]))

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn("'not-a-vector' is not valid for 'network_vectors'", err.exception.args[0])
        self.assertFalse(mm.client.post.called)

    def test_exists_unexpected_response(self, *args):
        mm = self._manager(dict(name='my_dos_profile'))
        mm.client.get.return_value = dict(code=503, contents='internal server error')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('internal server error', err.exception.args[0])

    def test_update_profile(self, *args):
        mm = self._existing(dict(name='my_dos_profile', description='changed', threshold_sensitivity='low'))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['description'], 'changed')
        self.assertEqual(results['threshold_sensitivity'], 'low')
        self.assertEqual(mm.client.patch.call_count, 1)
        self.assertEqual(mm.client.patch.call_args[0][0], PROFILE_URI)
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(description='changed', thresholdSensitivity='low'))

    def test_update_idempotent(self, *args):
        mm = self._existing(matching_args())

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        for key in ('application', 'network_vectors', 'dns_vectors', 'sip_vectors'):
            self.assertNotIn(key, results)
        self.assertFalse(mm.client.patch.called)
        self.assertFalse(mm.client.post.called)

    def test_update_with_only_name_is_idempotent(self, *args):
        mm = self._existing(dict(name='my_dos_profile'))

        self.assertFalse(mm.exec_module()['changed'])
        self.assertFalse(mm.client.patch.called)

    def test_update_vector_replaces_the_whole_list(self, *args):
        mm = self._existing(dict(
            name='my_dos_profile',
            network_vectors=[dict(name='tcp-syn-flood', state='mitigate', detection_threshold_eps='3000', auto_blacklist=True)],
        ))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['network_vectors'], [dict(name='tcp-syn-flood', change='updated')])
        expected = copy.deepcopy(load_fixture('load_dos_profile_network.json')['networkAttackVector'])
        expected[0].update(rateThreshold=3000, autoBlacklisting='enabled')
        self.assertEqual(mm.client.patch.call_count, 1)
        self.assertEqual(mm.client.patch.call_args[0][0], NETWORK_URI)
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(networkAttackVector=expected))

    def test_update_adds_vector(self, *args):
        mm = self._existing(dict(
            name='my_dos_profile', network_vectors=[dict(name='tcp-ack-flood', detection_threshold_eps='100')]
        ))

        results = mm.exec_module()

        self.assertEqual(results['network_vectors'], [dict(name='tcp-ack-flood', change='created')])
        expected = copy.deepcopy(load_fixture('load_dos_profile_network.json')['networkAttackVector'])
        expected.append(dict(name='tcp-ack-flood', state='mitigate', rateThreshold=100))
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(networkAttackVector=expected))
        self.assertFalse(mm.client.post.called)

    def test_update_removes_disabled_vector(self, *args):
        mm = self._existing(dict(name='my_dos_profile', network_vectors=[dict(name='udp-flood', state='disabled')]))

        results = mm.exec_module()

        self.assertEqual(results['network_vectors'], [dict(name='udp-flood', change='removed')])
        expected = copy.deepcopy(load_fixture('load_dos_profile_network.json')['networkAttackVector'])[:1]
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(networkAttackVector=expected))

    def test_update_disabling_a_vector_that_is_not_there_is_idempotent(self, *args):
        mm = self._existing(dict(name='my_dos_profile', network_vectors=[dict(name='tcp-ack-flood', state='disabled')]))

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.patch.called)

    def test_update_vectors_of_all_families(self, *args):
        mm = self._existing(dict(
            name='my_dos_profile',
            dns_vectors=[dict(name='aaaa', detection_threshold_eps='900')],
            sip_vectors=[dict(name='invite', state='mitigate'), dict(name='register', state='detect-only')],
        ))

        results = mm.exec_module()

        self.assertEqual(results['dns_vectors'], [dict(name='aaaa', change='updated')])
        self.assertEqual(
            results['sip_vectors'], [dict(name='invite', change='updated'), dict(name='register', change='created')]
        )
        self.assertEqual(
            [(call[0][0], call[1]['data']) for call in mm.client.patch.call_args_list],
            [
                (DNS_URI, dict(dnsQueryVector=[dict(name='aaaa', rateThreshold=900, state='mitigate')])),
                (SIP_URI, dict(sipAttackVector=[
                    dict(name='invite', state='mitigate'), dict(name='register', state='detect-only')
                ])),
            ],
        )

    def test_update_creates_missing_container(self, *args):
        mm = self._existing(
            dict(name='my_dos_profile', network_vectors=[dict(name='udp-flood', state='detect-only')]), network=None
        )

        results = mm.exec_module()

        self.assertEqual(results['network_vectors'], [dict(name='udp-flood', change='created')])
        self.assertEqual(mm.client.post.call_count, 1)
        self.assertEqual(mm.client.post.call_args[0][0], PROFILE_URI + '/dos-network/')
        self.assertEqual(mm.client.post.call_args[1]['data'], dict(name='my_dos_profile'))
        self.assertEqual(mm.client.patch.call_args[0][0], NETWORK_URI)
        self.assertEqual(
            mm.client.patch.call_args[1]['data'], dict(networkAttackVector=[dict(name='udp-flood', state='detect-only')])
        )

    def test_update_application(self, *args):
        mm = self._existing(dict(
            name='my_dos_profile', application=dict(rtbh_duration=900, trigger_irule=True, scrubbing_enable=False)
        ))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['application'], dict(rtbh_duration='900', trigger_irule='enabled'))
        self.assertEqual(mm.client.patch.call_count, 1)
        self.assertEqual(mm.client.patch.call_args[0][0], APPLICATION_URI)
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(rtbhDurationSec=900, triggerIrule='enabled'))

    def test_update_creates_missing_application_container(self, *args):
        mm = self._existing(
            dict(name='my_dos_profile', application=dict(single_page_application=True)), application=None
        )

        mm.exec_module()

        self.assertEqual(mm.client.post.call_args[0][0], PROFILE_URI + '/application/')
        self.assertEqual(
            mm.client.post.call_args[1]['data'], dict(name='my_dos_profile', singlePageApplication='enabled')
        )
        self.assertFalse(mm.client.patch.called)

    def test_update_application_with_defaults_on_missing_container_is_idempotent(self, *args):
        mm = self._existing(dict(name='my_dos_profile', application=dict(trigger_irule=False)), application=None)

        self.assertFalse(mm.exec_module()['changed'])
        self.assertFalse(mm.client.post.called)

    def test_update_profile_and_children_together(self, *args):
        mm = self._existing(dict(
            name='my_dos_profile', description='changed', application=dict(rtbh_duration=900),
            network_vectors=[dict(name='udp-flood', state='disabled')],
        ))

        mm.exec_module()

        self.assertEqual(
            [call[0][0] for call in mm.client.patch.call_args_list], [PROFILE_URI, APPLICATION_URI, NETWORK_URI]
        )

    def test_update_check_mode(self, *args):
        mm = self._existing(dict(
            name='my_dos_profile', description='changed', application=dict(rtbh_duration=900),
            network_vectors=[dict(name='udp-flood', state='disabled')], _ansible_check_mode=True,
        ))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['network_vectors'], [dict(name='udp-flood', change='removed')])
        self.assertFalse(mm.client.patch.called)
        self.assertFalse(mm.client.post.called)

    def test_update_profile_failure(self, *args):
        mm = self._existing(dict(name='my_dos_profile', description='changed'))
        mm.client.patch.return_value = dict(code=400, contents='invalid description')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid description', err.exception.args[0])

    def test_update_vector_failure(self, *args):
        mm = self._existing(dict(name='my_dos_profile', network_vectors=[dict(name='udp-flood', state='disabled')]))
        mm.client.patch.return_value = dict(code=400, contents='invalid vector')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid vector', err.exception.args[0])

    def test_update_application_failure(self, *args):
        mm = self._existing(dict(name='my_dos_profile', application=dict(rtbh_duration=900)))
        mm.client.patch.return_value = dict(code=400, contents='invalid application')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid application', err.exception.args[0])

    def test_update_read_profile_failure(self, *args):
        mm = self._manager(dict(name='my_dos_profile'))
        mm.exists = Mock(return_value=True)
        mm.client.get.return_value = dict(code=500, contents='read failed')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('read failed', err.exception.args[0])

    def test_update_read_container_failure(self, *args):
        mm = self._existing(dict(name='my_dos_profile', network_vectors=[dict(name='udp-flood')]))
        mm.client.get.side_effect = lambda uri, **kwargs: (
            dict(code=500, contents='container failed') if uri.endswith('/dos-network/my_dos_profile')
            else dict(code=200, contents=load_fixture('load_dos_profile_module.json'))
        )

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('container failed', err.exception.args[0])

    def test_remove_profile(self, *args):
        mm = self._manager(dict(name='my_dos_profile', state='absent'))
        mm.client.get.side_effect = [
            dict(code=200, contents=load_fixture('load_dos_profile_module.json')),
            dict(code=404, contents='not found'),
        ]
        mm.client.delete.return_value = dict(code=200, contents={})

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(mm.client.delete.call_args[0][0], PROFILE_URI)

    def test_remove_profile_idempotent(self, *args):
        mm = self._manager(dict(name='my_dos_profile', state='absent'))
        mm.client.get.return_value = dict(code=404, contents='not found')

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.delete.called)

    def test_remove_profile_check_mode(self, *args):
        mm = self._existing(dict(name='my_dos_profile', state='absent', _ansible_check_mode=True))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertFalse(mm.client.delete.called)

    def test_remove_profile_failure(self, *args):
        mm = self._existing(dict(name='my_dos_profile', state='absent'))
        mm.client.delete.return_value = dict(code=400, contents='profile is in use')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('in use', err.exception.args[0])

    def test_remove_profile_still_exists(self, *args):
        mm = self._existing(dict(name='my_dos_profile', state='absent'))

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('Failed to delete', err.exception.args[0])

    def test_announce_deprecations(self, *args):
        mm = self._manager(dict(name='my_dos_profile'))
        result = {'__warnings': [dict(msg='old option', version='9.9.9')]}

        mm._announce_deprecations(result)

        mm.client.module.deprecate.assert_called_once_with(msg='old option', version='9.9.9')
        self.assertNotIn('__warnings', result)

    def test_main_success(self, *args):
        set_module_args(dict(name='my_dos_profile'))

        with patch.object(bigip_dos_profile, 'Connection'), \
                patch.object(bigip_dos_profile.ModuleManager, 'exec_module') as exec_module:
            exec_module.return_value = dict(changed=True)
            with self.assertRaises(AnsibleExitJson) as result:
                bigip_dos_profile.main()

        self.assertTrue(result.exception.args[0]['changed'])

    def test_main_failure(self, *args):
        set_module_args(dict(name='my_dos_profile'))

        with patch.object(bigip_dos_profile, 'Connection'), \
                patch.object(bigip_dos_profile.ModuleManager, 'exec_module') as exec_module:
            exec_module.side_effect = F5ModuleError('boom')
            with self.assertRaises(AnsibleFailJson) as result:
                bigip_dos_profile.main()

        self.assertEqual(result.exception.args[0]['msg'], 'boom')
