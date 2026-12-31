# -*- coding: utf-8 -*-
#
# Copyright: (c) 2026, F5 Networks Inc.
# GNU General Public License v3.0 (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import (absolute_import, division, print_function)
__metaclass__ = type

import json
import os

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.f5networks.f5_bigip.plugins.modules import bigip_apm_profile
from ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_apm_profile import (
    ApiParameters, ArgumentSpec, ModuleManager, ModuleParameters, build_payload, diff_settings,
    normalize_api_settings, normalize_module_settings, report_settings
)
from ansible_collections.f5networks.f5_bigip.plugins.module_utils.common import F5ModuleError
from ansible_collections.f5networks.f5_bigip.tests.compat import unittest
from ansible_collections.f5networks.f5_bigip.tests.compat.mock import Mock, MagicMock, patch
from ansible_collections.f5networks.f5_bigip.tests.modules.utils import (
    set_module_args, fail_json, exit_json, AnsibleExitJson, AnsibleFailJson
)


fixture_path = os.path.join(os.path.dirname(__file__), 'fixtures')
fixture_data = {}

PROFILE_URI = '/mgmt/tm/apm/profile/access/~Common~my_profile'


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


def matching_args():
    """Task options that are the same as the settings in load_apm_profile_module.json."""
    return dict(
        name='my_profile',
        parent='access',
        access_policy='my_profile',
        profile_type='all',
        access_policy_timeout=600,
        inactivity_timeout=1800,
        max_session_timeout=28800,
        logout_uri_timeout=10,
        logout_uri_include=['/signout', '/logout.html'],
        max_concurrent_sessions=2,
        max_concurrent_users=500,
        max_in_progress_sessions=128,
        min_failure_delay=2,
        max_failure_delay=5,
        default_language='en',
        accept_languages=['de', 'en'],
        domain_mode='single-domain',
        http_only_cookie=True,
        persistent_cookie=False,
        secure_cookie=True,
        samesite_cookie=True,
        samesite_cookie_attr_value='lax',
        restrict_to_single_client_ip=True,
        use_http_503_on_error=False,
        sso_name='my_sso',
        log_settings=['default-log-setting'],
    )


def device_args():
    """The options of the integration test, which are the same as the settings in load_apm_profile_device.json.

    That fixture is a response of a BIG-IP 17.5.1.3 for the profile that the integration test creates.
    """
    return dict(
        name='integration_test_apm_profile',
        access_policy='integration_test_apm_profile_source',
        access_policy_timeout=600,
        inactivity_timeout=1800,
        max_session_timeout=28800,
        logout_uri_timeout=10,
        logout_uri_include=['/logout.html', '/signout'],
        max_concurrent_users=500,
        max_concurrent_sessions=2,
        default_language='en',
        accept_languages=['en', 'de'],
        http_only_cookie=True,
        secure_cookie=True,
        persistent_cookie=False,
        samesite_cookie=True,
        samesite_cookie_attr_value='lax',
        restrict_to_single_client_ip=True,
        log_settings=['default-log-setting'],
    )


# One different value for every option of device_args() that is not a name.
DEVICE_CHANGES = dict(
    access_policy='other_policy',
    access_policy_timeout=601,
    inactivity_timeout=1801,
    max_session_timeout=28801,
    logout_uri_timeout=11,
    logout_uri_include=['/other'],
    max_concurrent_users=501,
    max_concurrent_sessions=3,
    default_language='de',
    accept_languages=['en'],
    http_only_cookie=False,
    secure_cookie=False,
    persistent_cookie=True,
    samesite_cookie=False,
    samesite_cookie_attr_value='strict',
    restrict_to_single_client_ip=False,
    log_settings=[],
)


class TestHelpers(unittest.TestCase):
    def test_normalize_module_settings(self):
        params = dict(
            name='my_profile', parent='access', access_policy_timeout=600, http_only_cookie=True,
            persistent_cookie=False, logout_uri_include=['/logout.html'], accept_languages=None, sso_name='/Foo/sso',
            log_settings=['one', '/Foo/two'],
        )

        self.assertEqual(normalize_module_settings(params, 'Bar'), dict(
            parent='/Bar/access', access_policy_timeout='600', http_only_cookie='true',
            persistent_cookie='false', logout_uri_include=['/logout.html'], sso_name='/Foo/sso',
            log_settings=['/Bar/one', '/Foo/two'],
        ))

    def test_normalize_module_settings_access_policy_and_no_parent(self):
        self.assertEqual(
            normalize_module_settings(dict(access_policy='portal_policy', parent='none'), 'Foo'),
            dict(access_policy='/Foo/portal_policy', parent='none')
        )

    def test_diff_settings_parent_none(self):
        no_parent = normalize_api_settings(load_fixture('load_apm_profile_minimal.json'))
        with_parent = normalize_api_settings(load_fixture('load_apm_profile_module.json'))

        self.assertEqual(diff_settings(dict(parent='none'), no_parent), {})
        self.assertEqual(diff_settings(dict(parent='none'), with_parent), dict(parent='none'))
        self.assertEqual(diff_settings(dict(parent='/Common/access'), no_parent), dict(parent='/Common/access'))

    def test_normalize_module_settings_keeps_empty_lists(self):
        self.assertEqual(
            normalize_module_settings(dict(logout_uri_include=[], log_settings=[]), 'Common'),
            dict(logout_uri_include=[], log_settings=[])
        )

    def test_normalize_api_settings(self):
        result = normalize_api_settings(load_fixture('load_apm_profile_module.json'))

        self.assertEqual(result['parent'], '/Common/access')
        self.assertEqual(result['profile_type'], 'all')
        self.assertEqual(result['access_policy_timeout'], '600')
        self.assertEqual(result['http_only_cookie'], 'true')
        self.assertEqual(result['persistent_cookie'], 'false')
        self.assertEqual(result['use_http_503_on_error'], 'false')
        self.assertEqual(result['logout_uri_include'], ['/logout.html', '/signout'])
        self.assertEqual(result['accept_languages'], ['en', 'de'])
        self.assertEqual(result['sso_name'], '/Common/my_sso')
        self.assertEqual(result['log_settings'], ['/Common/default-log-setting'])

    def test_normalize_api_settings_leaves_out_missing_values(self):
        result = normalize_api_settings(load_fixture('load_apm_profile_minimal.json'))

        for option in ('parent', 'sso_name', 'log_settings', 'logout_uri_include'):
            self.assertNotIn(option, result)
        self.assertEqual(result['max_concurrent_users'], '0')

    def test_diff_settings_no_change(self):
        have = normalize_api_settings(load_fixture('load_apm_profile_module.json'))
        want = normalize_module_settings(matching_args(), 'Common')

        self.assertEqual(diff_settings(want, have), {})

    def test_diff_settings_changes(self):
        have = normalize_api_settings(load_fixture('load_apm_profile_module.json'))
        want = normalize_module_settings(dict(
            inactivity_timeout=900, secure_cookie=False, samesite_cookie_attr_value='strict',
            logout_uri_include=['/other'], log_settings=[],
        ), 'Common')

        self.assertEqual(diff_settings(want, have), dict(
            inactivity_timeout='900', secure_cookie='false', samesite_cookie_attr_value='strict',
            logout_uri_include=['/other'], log_settings=[],
        ))

    def test_diff_settings_lists_ignore_order(self):
        have = normalize_api_settings(load_fixture('load_apm_profile_module.json'))
        want = normalize_module_settings(dict(accept_languages=['de', 'en'], logout_uri_include=['/signout', '/logout.html']), 'Common')

        self.assertEqual(diff_settings(want, have), {})

    def test_diff_settings_empty_values_on_a_profile_without_them_are_no_change(self):
        have = normalize_api_settings(load_fixture('load_apm_profile_minimal.json'))
        want = normalize_module_settings(dict(logout_uri_include=[], log_settings=[]), 'Common')

        self.assertEqual(diff_settings(want, have), {})

    def test_build_payload(self):
        payload = build_payload(dict(
            access_policy_timeout='600', http_only_cookie='true', persistent_cookie='false', parent='/Common/access',
            profile_type='all', log_settings=['/Common/default-log-setting'], logout_uri_include=[],
        ))

        self.assertEqual(payload, dict(
            accessPolicyTimeout=600, httponlyCookie='true', persistentCookie='false', defaultsFrom='/Common/access',
            type='all', logSettings=['/Common/default-log-setting'], logoutUriInclude=[],
        ))

    def test_report_settings(self):
        self.assertEqual(
            report_settings(dict(access_policy_timeout='600', http_only_cookie='true', secure_cookie='false')),
            dict(access_policy_timeout=600, http_only_cookie=True, secure_cookie=False)
        )


class TestParameters(unittest.TestCase):
    def test_module_parameters(self):
        p = ModuleParameters(params=dict(
            name='my_profile', partition='Foo', access_policy_timeout=600, parent='access',
        ))

        self.assertEqual(p.name, 'my_profile')
        self.assertEqual(p.partition, 'Foo')
        self.assertEqual(p.settings, dict(access_policy_timeout='600', parent='/Foo/access'))

    def test_module_parameters_default_partition(self):
        self.assertEqual(ModuleParameters(params=dict(name='my_profile')).partition, 'Common')
        self.assertEqual(ModuleParameters(params=dict(name='my_profile')).settings, {})

    def test_api_parameters(self):
        self.assertEqual(
            ApiParameters(params=load_fixture('load_apm_profile_module.json')).full_path, '/Common/my_profile'
        )

    def test_argument_spec(self):
        spec = ArgumentSpec().argument_spec

        self.assertTrue(spec['name']['required'])
        self.assertEqual(spec['state']['choices'], ['present', 'absent'])
        self.assertEqual(spec['partition']['default'], 'Common')
        self.assertEqual(spec['domain_mode']['choices'], ['single-domain', 'multi-domain'])
        self.assertEqual(spec['samesite_cookie_attr_value']['choices'], ['strict', 'lax', 'none'])
        self.assertEqual(spec['inactivity_timeout']['type'], 'int')
        self.assertEqual(spec['log_settings']['elements'], 'str')


class TestManager(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_apm_profile.send_teem')
        self.m1 = self.p1.start()
        self.m1.return_value = True
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_apm_profile.F5Client')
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
        self.m2.return_value = MagicMock()
        set_module_args(args)
        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )
        return ModuleManager(module=module)

    def _existing(self, args, fixture='load_apm_profile_module.json'):
        mm = self._manager(args)
        mm.client.get.return_value = dict(code=200, contents=load_fixture(fixture))
        mm.client.patch.return_value = dict(code=200, contents={})
        mm.client.delete.return_value = dict(code=200, contents={})
        return mm

    def _missing(self, args):
        mm = self._manager(args)
        mm.client.get.return_value = dict(code=404, contents='not found')
        mm.client.post.return_value = dict(code=200, contents={})
        return mm

    def test_update_with_the_options_of_the_integration_test_is_idempotent_on_a_real_device_response(self, *args):
        mm = self._existing(device_args(), fixture='load_apm_profile_device.json')

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertEqual(mm.changes, {})
        self.assertFalse(mm.client.patch.called)
        self.assertFalse(mm.client.post.called)

    def test_update_changes_each_option_of_the_integration_test_on_its_own_on_a_real_device_response(self, *args):
        self.assertEqual(sorted(DEVICE_CHANGES), sorted(set(device_args()) - set(['name'])))
        for option, value in DEVICE_CHANGES.items():
            with self.subTest(option):
                args = device_args()
                args[option] = value
                mm = self._existing(args, fixture='load_apm_profile_device.json')

                results = mm.exec_module()

                self.assertTrue(results['changed'])
                self.assertEqual(list(mm.changes), [option])
                self.assertEqual(mm.client.patch.call_count, 1)
                self.assertEqual(list(mm.client.patch.call_args[1]['data']), [bigip_apm_profile.SETTINGS[option][0]])
                self.assertTrue(mm.client.patch.call_args[1]['data'])

    def test_real_device_response_has_no_description_to_compare(self, *args):
        self.assertNotIn('description', load_fixture('load_apm_profile_device.json'))
        self.assertNotIn('description', ArgumentSpec().argument_spec)

    def test_create_profile(self, *args):
        mm = self._missing(dict(
            name='my_profile', parent='access', access_policy_timeout=600,
            http_only_cookie=True, persistent_cookie=False, log_settings=['default-log-setting'],
            logout_uri_include=['/logout.html'],
        ))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['parent'], '/Common/access')
        self.assertEqual(results['access_policy_timeout'], 600)
        self.assertIs(results['http_only_cookie'], True)
        self.assertIs(results['persistent_cookie'], False)
        self.assertEqual(results['log_settings'], ['/Common/default-log-setting'])
        self.assertEqual(mm.client.post.call_args[0][0], '/mgmt/tm/apm/profile/access')
        self.assertEqual(mm.client.post.call_args[1]['data'], dict(
            name='my_profile', partition='Common', defaultsFrom='/Common/access',
            accessPolicyTimeout=600, httponlyCookie='true', persistentCookie='false',
            logSettings=['/Common/default-log-setting'], logoutUriInclude=['/logout.html'],
        ))

    def test_create_profile_with_only_a_name(self, *args):
        mm = self._missing(dict(name='my_profile'))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(mm.client.post.call_args[1]['data'], dict(name='my_profile', partition='Common'))

    def test_create_profile_with_an_access_policy(self, *args):
        mm = self._missing(dict(name='my_profile', access_policy='portal_policy', inactivity_timeout=60))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['access_policy'], '/Common/portal_policy')
        self.assertEqual(mm.client.post.call_args[1]['data'], dict(
            name='my_profile', partition='Common', accessPolicy='/Common/portal_policy', inactivityTimeout=60
        ))

    def test_create_profile_without_a_parent(self, *args):
        mm = self._missing(dict(name='my_profile', parent='none'))

        mm.exec_module()

        self.assertEqual(
            mm.client.post.call_args[1]['data'], dict(name='my_profile', partition='Common', defaultsFrom='none')
        )

    def test_create_profile_without_an_access_policy_is_rejected_by_the_device(self, *args):
        mm = self._missing(dict(name='my_profile'))
        mm.client.post.return_value = dict(code=400, contents='The child access profile must have a valid access policy.')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('must have a valid access policy', err.exception.args[0])

    def test_create_profile_in_partition(self, *args):
        mm = self._missing(dict(name='my_profile', partition='Foo', sso_name='my_sso', profile_type='ltm-apm'))

        mm.exec_module()

        self.assertEqual(mm.client.get.call_args[0][0], '/mgmt/tm/apm/profile/access/~Foo~my_profile')
        self.assertEqual(
            mm.client.post.call_args[1]['data'],
            dict(name='my_profile', partition='Foo', ssoName='/Foo/my_sso', type='ltm-apm')
        )

    def test_create_profile_check_mode(self, *args):
        mm = self._missing(dict(name='my_profile', inactivity_timeout=60, _ansible_check_mode=True))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['inactivity_timeout'], 60)
        self.assertFalse(mm.client.post.called)

    def test_create_profile_failure(self, *args):
        mm = self._missing(dict(name='my_profile', inactivity_timeout=60))
        mm.client.post.return_value = dict(code=400, contents='invalid profile')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid profile', err.exception.args[0])

    def test_exists_unexpected_response(self, *args):
        mm = self._manager(dict(name='my_profile'))
        mm.client.get.return_value = dict(code=503, contents='internal server error')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('internal server error', err.exception.args[0])

    def test_update_profile(self, *args):
        mm = self._existing(dict(
            name='my_profile', inactivity_timeout=900, secure_cookie=False, samesite_cookie_attr_value='strict',
            logout_uri_include=['/logout.html'], log_settings=[],
        ))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['inactivity_timeout'], 900)
        self.assertIs(results['secure_cookie'], False)
        self.assertEqual(results['log_settings'], [])
        self.assertEqual(mm.client.patch.call_count, 1)
        self.assertEqual(mm.client.patch.call_args[0][0], PROFILE_URI)
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(
            inactivityTimeout=900, secureCookie='false', samesiteCookieAttrValue='strict',
            logoutUriInclude=['/logout.html'], logSettings=[],
        ))

    def test_update_idempotent(self, *args):
        mm = self._existing(matching_args())

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.patch.called)

    def test_update_with_only_name_is_idempotent(self, *args):
        mm = self._existing(dict(name='my_profile'))

        self.assertFalse(mm.exec_module()['changed'])
        self.assertFalse(mm.client.patch.called)

    def test_description_is_not_an_option(self, *args):
        set_module_args(dict(name='my_profile', description='foo'))

        with self.assertRaises(AnsibleFailJson) as result:
            AnsibleModule(argument_spec=self.spec.argument_spec, supports_check_mode=True)

        self.assertIn('description', result.exception.args[0]['msg'])

    def test_update_empty_values_on_a_profile_without_them_are_idempotent(self, *args):
        mm = self._existing(
            dict(name='plain_profile', log_settings=[], logout_uri_include=[]),
            fixture='load_apm_profile_minimal.json',
        )

        self.assertFalse(mm.exec_module()['changed'])

    def test_update_with_the_same_type_is_idempotent(self, *args):
        mm = self._existing(dict(name='my_profile', profile_type='all'))

        self.assertFalse(mm.exec_module()['changed'])

    def test_update_cannot_change_the_type(self, *args):
        mm = self._existing(dict(name='my_profile', profile_type='ltm-apm'))

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn("cannot be changed, it is 'all'", err.exception.args[0])
        self.assertFalse(mm.client.patch.called)

    def test_update_check_mode(self, *args):
        mm = self._existing(dict(name='my_profile', inactivity_timeout=900, _ansible_check_mode=True))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertFalse(mm.client.patch.called)

    def test_update_failure(self, *args):
        mm = self._existing(dict(name='my_profile', inactivity_timeout=900))
        mm.client.patch.return_value = dict(code=400, contents='invalid timeout')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid timeout', err.exception.args[0])

    def test_update_read_failure(self, *args):
        mm = self._manager(dict(name='my_profile', inactivity_timeout=900))
        mm.exists = Mock(return_value=True)
        mm.client.get.return_value = dict(code=500, contents='read failed')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('read failed', err.exception.args[0])

    def test_remove_profile(self, *args):
        mm = self._manager(dict(name='my_profile', state='absent'))
        mm.client.get.side_effect = [
            dict(code=200, contents=load_fixture('load_apm_profile_module.json')),
            dict(code=404, contents='not found'),
        ]
        mm.client.delete.return_value = dict(code=200, contents={})

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(mm.client.delete.call_args[0][0], PROFILE_URI)

    def test_remove_profile_idempotent(self, *args):
        mm = self._manager(dict(name='my_profile', state='absent'))
        mm.client.get.return_value = dict(code=404, contents='not found')

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.delete.called)

    def test_remove_profile_check_mode(self, *args):
        mm = self._existing(dict(name='my_profile', state='absent', _ansible_check_mode=True))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertFalse(mm.client.delete.called)

    def test_remove_profile_failure(self, *args):
        mm = self._existing(dict(name='my_profile', state='absent'))
        mm.client.delete.return_value = dict(code=400, contents='profile is in use')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('in use', err.exception.args[0])

    def test_remove_profile_still_exists(self, *args):
        mm = self._existing(dict(name='my_profile', state='absent'))

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('Failed to delete', err.exception.args[0])

    def test_announce_deprecations(self, *args):
        mm = self._manager(dict(name='my_profile'))
        result = {'__warnings': [dict(msg='old option', version='9.9.9')]}

        mm._announce_deprecations(result)

        mm.client.module.deprecate.assert_called_once_with(msg='old option', version='9.9.9')
        self.assertNotIn('__warnings', result)

    def test_main_success(self, *args):
        set_module_args(dict(name='my_profile'))

        with patch.object(bigip_apm_profile, 'Connection'), \
                patch.object(bigip_apm_profile.ModuleManager, 'exec_module') as exec_module:
            exec_module.return_value = dict(changed=True)
            with self.assertRaises(AnsibleExitJson) as result:
                bigip_apm_profile.main()

        self.assertTrue(result.exception.args[0]['changed'])

    def test_main_failure(self, *args):
        set_module_args(dict(name='my_profile'))

        with patch.object(bigip_apm_profile, 'Connection'), \
                patch.object(bigip_apm_profile.ModuleManager, 'exec_module') as exec_module:
            exec_module.side_effect = F5ModuleError('boom')
            with self.assertRaises(AnsibleFailJson) as result:
                bigip_apm_profile.main()

        self.assertEqual(result.exception.args[0]['msg'], 'boom')
