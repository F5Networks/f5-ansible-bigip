#!/usr/bin/python
# -*- coding: utf-8 -*-
#
# Copyright: (c) 2026, F5 Networks Inc.
# GNU General Public License v3.0 (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function
__metaclass__ = type

DOCUMENTATION = r'''
---
module: bigip_apm_profile
short_description: Manage APM access profiles on a BIG-IP
description:
  - Manage APM access profiles on a BIG-IP and their common settings such as timeouts, cookies, logout URIs, single
    sign-on and logging.
  - To import or export the access policy of a profile, use the C(bigip_apm_policy_import) and
    C(bigip_apm_policy_fetch) modules.
version_added: 3.16.0
options:
  name:
    description:
      - Specifies the name of the access profile.
    type: str
    required: True
  parent:
    description:
      - Specifies the access profile that this profile inherits its settings from.
      - Names without a partition are placed in the partition set by C(partition).
      - Use C(none) for a profile that does not inherit from another profile.
      - When not specified for a new profile, the device uses C(/Common/access).
    type: str
  access_policy:
    description:
      - Specifies the access policy that the profile uses.
      - Names without a partition are placed in the partition set by C(partition).
      - A profile that inherits from another profile, which is the default, must have a valid access policy when it is
        created. The device does not create one, so the policy has to exist already, for example imported with
        C(bigip_apm_policy_import) using C(type=access_policy).
    type: str
  profile_type:
    description:
      - Specifies the type of the access profile, for example C(all), C(ltm-apm), C(ssl-vpn), C(ssl-vpn-only)
        or C(sso).
      - The type can only be set when the profile is created, changing it for an existing profile fails.
      - When not specified for a new profile, the device uses C(all).
    type: str
  access_policy_timeout:
    description:
      - Time in seconds that a user has to complete the access policy before the session is closed.
      - The device default is C(300).
    type: int
  inactivity_timeout:
    description:
      - Time in seconds after which an inactive session is closed, C(0) means the session does not time out.
      - The device default is C(900).
    type: int
  max_session_timeout:
    description:
      - Maximum lifetime in seconds of a session, C(0) means the session lifetime is not limited.
      - The device default is C(604800).
    type: int
  logout_uri_timeout:
    description:
      - Time in seconds to wait after a logout URI was requested before the session is closed.
      - The device default is C(5).
    type: int
  logout_uri_include:
    description:
      - URIs that log the user out when they are requested, for example C(/logout.html).
      - The list replaces the URIs configured on the device, the order is not significant.
      - To remove all URIs, specify an empty list.
    type: list
    elements: str
  max_concurrent_sessions:
    description:
      - Maximum number of concurrent sessions for the profile, C(0) means unlimited.
    type: int
  max_concurrent_users:
    description:
      - Maximum number of concurrent users for the profile, C(0) means unlimited.
    type: int
  max_in_progress_sessions:
    description:
      - Maximum number of sessions that can be in progress at the same time.
      - The device default is C(128).
    type: int
  min_failure_delay:
    description:
      - Minimum delay in seconds before a failed logon attempt is answered.
      - The device default is C(2).
    type: int
  max_failure_delay:
    description:
      - Maximum delay in seconds before a failed logon attempt is answered.
      - The device default is C(5).
    type: int
  default_language:
    description:
      - Language that is used when the language of the user is not one of C(accept_languages), for example C(en).
    type: str
  accept_languages:
    description:
      - Languages that the profile accepts, for example C(en) or C(de).
      - The list replaces the languages configured on the device, the order is not significant.
    type: list
    elements: str
  domain_mode:
    description:
      - Whether the profile serves one domain or several domains.
    type: str
    choices:
      - single-domain
      - multi-domain
  http_only_cookie:
    description:
      - Whether the session cookie is marked as HTTP only.
    type: bool
  persistent_cookie:
    description:
      - Whether the session cookie is persistent.
    type: bool
  secure_cookie:
    description:
      - Whether the session cookie is marked as secure.
    type: bool
  samesite_cookie:
    description:
      - Whether the SameSite attribute is set on the session cookie.
    type: bool
  samesite_cookie_attr_value:
    description:
      - Value of the SameSite attribute of the session cookie.
    type: str
    choices:
      - strict
      - lax
      - none
  restrict_to_single_client_ip:
    description:
      - Whether a session is restricted to the IP address of the client that started it.
    type: bool
  use_http_503_on_error:
    description:
      - Whether HTTP status 503 is returned when an error occurs.
    type: bool
  sso_name:
    description:
      - Single sign-on configuration that is used by the profile.
      - Names without a partition are placed in the partition set by C(partition).
    type: str
  log_settings:
    description:
      - APM log settings that apply to the profile, for example C(default-log-setting).
      - Names without a partition are placed in the partition set by C(partition).
      - The list replaces the log settings configured on the device, the order is not significant.
      - To remove all log settings, specify an empty list.
    type: list
    elements: str
  partition:
    description:
      - Device partition to manage resources on.
    type: str
    default: Common
  state:
    description:
      - When C(present), ensures the access profile exists and matches the specified options.
      - When C(absent), ensures the access profile is removed.
      - A profile that is used by a virtual server cannot be removed.
    type: str
    choices:
      - present
      - absent
    default: present
notes:
  - Requires the APM module to be provisioned on the BIG-IP.
  - An access profile has no description on the BIG-IP, the device does not keep one, so this module has no option for it.
author:
  - F5 Networks (@F5Networks)
'''

EXAMPLES = r'''
- name: Create an access profile that uses an existing access policy
  bigip_apm_profile:
    name: portal_access
    access_policy: portal_policy
    state: present

- name: Configure timeouts and cookies
  bigip_apm_profile:
    name: portal_access
    access_policy_timeout: 600
    inactivity_timeout: 1800
    max_session_timeout: 28800
    http_only_cookie: true
    secure_cookie: true
    samesite_cookie: true
    samesite_cookie_attr_value: lax

- name: Configure logout URIs, languages, single sign-on and logging
  bigip_apm_profile:
    name: portal_access
    logout_uri_include:
      - /logout.html
      - /signout
    logout_uri_timeout: 10
    accept_languages:
      - en
      - de
    default_language: en
    sso_name: portal_sso
    log_settings:
      - default-log-setting

- name: Limit the concurrent sessions
  bigip_apm_profile:
    name: portal_access
    max_concurrent_users: 500
    max_concurrent_sessions: 2
    restrict_to_single_client_ip: true

- name: Remove an access profile
  bigip_apm_profile:
    name: portal_access
    state: absent
'''

RETURN = r'''
parent:
  description: The access profile that the profile inherits its settings from.
  returned: changed
  type: str
  sample: /Common/access
access_policy:
  description: The access policy of the profile.
  returned: changed
  type: str
  sample: /Common/portal_policy
profile_type:
  description: The type of the access profile.
  returned: changed
  type: str
  sample: all
access_policy_timeout:
  description: The access policy timeout in seconds.
  returned: changed
  type: int
  sample: 600
inactivity_timeout:
  description: The inactivity timeout in seconds.
  returned: changed
  type: int
  sample: 1800
max_session_timeout:
  description: The maximum session timeout in seconds.
  returned: changed
  type: int
  sample: 28800
logout_uri_timeout:
  description: The logout URI timeout in seconds.
  returned: changed
  type: int
  sample: 10
logout_uri_include:
  description: The logout URIs of the profile.
  returned: changed
  type: list
  sample: ['/logout.html']
max_concurrent_sessions:
  description: The maximum number of concurrent sessions.
  returned: changed
  type: int
  sample: 2
max_concurrent_users:
  description: The maximum number of concurrent users.
  returned: changed
  type: int
  sample: 500
max_in_progress_sessions:
  description: The maximum number of sessions in progress.
  returned: changed
  type: int
  sample: 128
min_failure_delay:
  description: The minimum failure delay in seconds.
  returned: changed
  type: int
  sample: 2
max_failure_delay:
  description: The maximum failure delay in seconds.
  returned: changed
  type: int
  sample: 5
default_language:
  description: The default language of the profile.
  returned: changed
  type: str
  sample: en
accept_languages:
  description: The languages the profile accepts.
  returned: changed
  type: list
  sample: ['en', 'de']
domain_mode:
  description: The domain mode of the profile.
  returned: changed
  type: str
  sample: single-domain
http_only_cookie:
  description: Whether the session cookie is marked as HTTP only.
  returned: changed
  type: bool
  sample: true
persistent_cookie:
  description: Whether the session cookie is persistent.
  returned: changed
  type: bool
  sample: false
secure_cookie:
  description: Whether the session cookie is marked as secure.
  returned: changed
  type: bool
  sample: true
samesite_cookie:
  description: Whether the SameSite attribute is set on the session cookie.
  returned: changed
  type: bool
  sample: true
samesite_cookie_attr_value:
  description: The value of the SameSite attribute.
  returned: changed
  type: str
  sample: lax
restrict_to_single_client_ip:
  description: Whether a session is restricted to the IP address of its client.
  returned: changed
  type: bool
  sample: true
use_http_503_on_error:
  description: Whether HTTP status 503 is returned when an error occurs.
  returned: changed
  type: bool
  sample: false
sso_name:
  description: The single sign-on configuration of the profile.
  returned: changed
  type: str
  sample: /Common/portal_sso
log_settings:
  description: The log settings of the profile.
  returned: changed
  type: list
  sample: ['/Common/default-log-setting']
'''

from datetime import datetime

from ansible.module_utils.basic import AnsibleModule, env_fallback
from ansible.module_utils.connection import Connection

from ..module_utils.client import F5Client, send_teem
from ..module_utils.common import (
    F5ModuleError, AnsibleF5Parameters, transform_name, fq_name
)


# Option of the task -> (attribute of the API, kind of value). The kinds are str, int, bool (the device uses the strings
# true and false), list, fqname and fqlist (names that get the partition added).
SETTINGS = dict(
    parent=('defaultsFrom', 'fqname'),
    access_policy=('accessPolicy', 'fqname'),
    profile_type=('type', 'str'),
    access_policy_timeout=('accessPolicyTimeout', 'int'),
    inactivity_timeout=('inactivityTimeout', 'int'),
    max_session_timeout=('maxSessionTimeout', 'int'),
    logout_uri_timeout=('logoutUriTimeout', 'int'),
    logout_uri_include=('logoutUriInclude', 'list'),
    max_concurrent_sessions=('maxConcurrentSessions', 'int'),
    max_concurrent_users=('maxConcurrentUsers', 'int'),
    max_in_progress_sessions=('maxInProgressSessions', 'int'),
    min_failure_delay=('minFailureDelay', 'int'),
    max_failure_delay=('maxFailureDelay', 'int'),
    default_language=('defaultLanguage', 'str'),
    accept_languages=('acceptLanguages', 'list'),
    domain_mode=('domainMode', 'str'),
    http_only_cookie=('httponlyCookie', 'bool'),
    persistent_cookie=('persistentCookie', 'bool'),
    secure_cookie=('secureCookie', 'bool'),
    samesite_cookie=('samesiteCookie', 'bool'),
    samesite_cookie_attr_value=('samesiteCookieAttrValue', 'str'),
    restrict_to_single_client_ip=('restrictToSingleClientIp', 'bool'),
    use_http_503_on_error=('useHttp_503OnError', 'bool'),
    sso_name=('ssoName', 'fqname'),
    log_settings=('logSettings', 'fqlist'),
)


def normalize_module_settings(params, partition):
    """Reduces the options of the task to the settings that were specified, in a form that can be compared."""
    result = {}
    for option, (dummy, kind) in SETTINGS.items():
        value = params.get(option)
        if value is None:
            continue
        if kind == 'int':
            value = str(value)
        elif kind == 'bool':
            value = 'true' if value else 'false'
        elif kind == 'fqname':
            value = value if value == 'none' else fq_name(partition, value)
        elif kind == 'fqlist':
            value = [fq_name(partition, item) for item in value]
        result[option] = value
    return result


def normalize_api_settings(params):
    """Reduces a profile read from the device to the same form as normalize_module_settings."""
    result = {}
    for option, (api_name, kind) in SETTINGS.items():
        value = params.get(api_name)
        if value is None:
            continue
        if kind == 'int':
            value = str(value)
        elif kind == 'bool':
            value = str(value).lower()
        result[option] = value
    return result


def diff_settings(want, have):
    """Returns the settings of the task that differ from the settings on the device."""
    changes = {}
    for option, value in want.items():
        current = have.get(option)
        if option == 'parent' and current is None:
            current = 'none'
        if isinstance(value, list):
            if set(value) != set(current or []):
                changes[option] = value
        elif value != current:
            changes[option] = value
    return changes


def build_payload(settings):
    """Builds the API attributes for settings in the form of normalize_module_settings."""
    payload = {}
    for option, value in settings.items():
        api_name, kind = SETTINGS[option]
        payload[api_name] = int(value) if kind == 'int' else value
    return payload


def report_settings(settings):
    """Turns settings into the values that are returned to the task."""
    result = {}
    for option, value in settings.items():
        kind = SETTINGS[option][1]
        if kind == 'int':
            value = int(value)
        elif kind == 'bool':
            value = value == 'true'
        result[option] = value
    return result


class Parameters(AnsibleF5Parameters):
    api_map = {
        'fullPath': 'full_path',
    }

    api_attributes = []

    returnables = list(SETTINGS)

    updatables = list(SETTINGS)


class ApiParameters(Parameters):
    pass


class ModuleParameters(Parameters):
    @property
    def settings(self):
        return normalize_module_settings(self._params, self.partition)


class ModuleManager(object):
    def __init__(self, *args, **kwargs):
        self.module = kwargs.get('module', None)
        self.connection = kwargs.get('connection', None)
        self.client = F5Client(module=self.module, client=self.connection)
        self.want = ModuleParameters(params=self.module.params)
        self.have = {}
        self.changes = {}

    def _announce_deprecations(self, result):
        warnings = result.pop('__warnings', [])
        for warning in warnings:
            self.client.module.deprecate(
                msg=warning['msg'],
                version=warning['version']
            )

    def exec_module(self):
        start = datetime.now().isoformat()
        changed = False
        result = dict()
        state = self.want.state

        if state == 'present':
            changed = self.present()
        elif state == 'absent':
            changed = self.absent()

        result.update(report_settings(self.changes))
        result.update(dict(changed=changed))
        self._announce_deprecations(result)
        send_teem(self.client, start)
        return result

    def present(self):
        if self.exists():
            return self.update()
        else:
            return self.create()

    def absent(self):
        if self.exists():
            return self.remove()
        return False

    def update(self):
        self.have = normalize_api_settings(self.read_current_from_device())
        self.changes = diff_settings(self.want.settings, self.have)
        if not self.changes:
            return False
        if 'profile_type' in self.changes:
            raise F5ModuleError(
                "The type of an existing access profile cannot be changed, it is '{0}'.".format(
                    self.have.get('profile_type')
                )
            )
        if self.module.check_mode:
            return True
        self.update_on_device()
        return True

    def remove(self):
        if self.module.check_mode:
            return True
        self.remove_from_device()
        if self.exists():
            raise F5ModuleError('Failed to delete the resource.')
        return True

    def create(self):
        self.changes = self.want.settings
        if self.module.check_mode:
            return True
        self.create_on_device()
        return True

    def _uri(self):
        return '/mgmt/tm/apm/profile/access/{0}'.format(
            transform_name(self.want.partition, self.want.name)
        )

    def exists(self):
        response = self.client.get(self._uri())
        if response['code'] == 404:
            return False
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])
        return True

    def create_on_device(self):
        params = build_payload(self.changes)
        params['name'] = self.want.name
        params['partition'] = self.want.partition
        response = self.client.post('/mgmt/tm/apm/profile/access', data=params)
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])
        return True

    def update_on_device(self):
        response = self.client.patch(self._uri(), data=build_payload(self.changes))
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])

    def remove_from_device(self):
        response = self.client.delete(self._uri())
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])

    def read_current_from_device(self):
        response = self.client.get(self._uri())
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])
        return response['contents']


class ArgumentSpec(object):
    def __init__(self):
        self.supports_check_mode = True
        argument_spec = dict(
            name=dict(required=True),
            parent=dict(),
            access_policy=dict(),
            profile_type=dict(),
            access_policy_timeout=dict(type='int'),
            inactivity_timeout=dict(type='int'),
            max_session_timeout=dict(type='int'),
            logout_uri_timeout=dict(type='int'),
            logout_uri_include=dict(type='list', elements='str'),
            max_concurrent_sessions=dict(type='int'),
            max_concurrent_users=dict(type='int'),
            max_in_progress_sessions=dict(type='int'),
            min_failure_delay=dict(type='int'),
            max_failure_delay=dict(type='int'),
            default_language=dict(),
            accept_languages=dict(type='list', elements='str'),
            domain_mode=dict(choices=['single-domain', 'multi-domain']),
            http_only_cookie=dict(type='bool'),
            persistent_cookie=dict(type='bool'),
            secure_cookie=dict(type='bool'),
            samesite_cookie=dict(type='bool'),
            samesite_cookie_attr_value=dict(choices=['strict', 'lax', 'none']),
            restrict_to_single_client_ip=dict(type='bool'),
            use_http_503_on_error=dict(type='bool'),
            sso_name=dict(),
            log_settings=dict(type='list', elements='str'),
            partition=dict(
                default='Common',
                fallback=(env_fallback, ['F5_PARTITION'])
            ),
            state=dict(
                default='present',
                choices=['present', 'absent']
            )
        )
        self.argument_spec = {}
        self.argument_spec.update(argument_spec)


def main():
    spec = ArgumentSpec()

    module = AnsibleModule(
        argument_spec=spec.argument_spec,
        supports_check_mode=spec.supports_check_mode,
    )

    try:
        mm = ModuleManager(module=module, connection=Connection(module._socket_path))
        results = mm.exec_module()
        module.exit_json(**results)
    except F5ModuleError as ex:
        module.fail_json(msg=str(ex))


if __name__ == '__main__':  # pragma: no cover
    main()
