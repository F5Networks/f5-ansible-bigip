#!/usr/bin/python
# -*- coding: utf-8 -*-
#
# Copyright: (c) 2026, F5 Networks Inc.
# GNU General Public License v3.0 (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function
__metaclass__ = type

DOCUMENTATION = r'''
---
module: bigip_afm_port_list
short_description: Manage AFM firewall port lists on a BIG-IP
description:
  - Manage AFM (Advanced Firewall Manager) firewall port lists on a BIG-IP.
  - Port lists group ports, port ranges and other port lists so that firewall rules can reference them.
version_added: 3.16.0
options:
  name:
    description:
      - Specifies the name of the port list.
    type: str
    required: True
  description:
    description:
      - Description of the port list.
      - To remove the description, set this option to an empty string.
    type: str
  ports:
    description:
      - Ports in the port list, for example C(80) or C(443).
      - Ranges are not accepted here, use C(port_ranges) for them.
      - The list replaces the ports configured on the device, the order is not significant.
      - To remove all ports, specify an empty list.
      - When not specified, the ports already on the device are left unchanged.
    type: list
    elements: str
  port_ranges:
    description:
      - Port ranges in the port list, written as C(start-end), for example C(8000-8100).
      - The BIG-IP stores ranges together with the ports, this module manages them separately.
      - The list replaces the port ranges configured on the device, the order is not significant.
      - To remove all port ranges, specify an empty list.
      - When not specified, the port ranges already on the device are left unchanged.
    type: list
    elements: str
  port_lists:
    description:
      - Other port lists nested in this port list.
      - Names without a partition are placed in the partition set by C(partition).
      - The list replaces the nested port lists configured on the device, the order is not significant.
      - To remove all nested port lists, specify an empty list.
      - When not specified, the nested port lists already on the device are left unchanged.
    type: list
    elements: str
  partition:
    description:
      - Device partition to manage resources on.
    type: str
    default: Common
  state:
    description:
      - When C(present), ensures the port list exists and matches the specified options.
      - When C(absent), ensures the port list is removed.
      - A port list that is in use by a firewall rule or policy cannot be removed.
    type: str
    choices:
      - present
      - absent
    default: present
notes:
  - Requires the AFM module to be provisioned on the BIG-IP.
author:
  - F5 Networks (@F5Networks)
'''

EXAMPLES = r'''
- name: Create a port list with ports
  bigip_afm_port_list:
    name: web_ports
    description: Web ports
    ports:
      - 80
      - 443
    state: present

- name: Create a port list with a port range and a nested port list
  bigip_afm_port_list:
    name: all_service_ports
    ports:
      - 22
    port_ranges:
      - 8000-8100
    port_lists:
      - web_ports
      - /Common/dns_ports
    state: present

- name: Replace the ports and remove all port ranges and nested lists
  bigip_afm_port_list:
    name: all_service_ports
    ports:
      - 22
      - 2222
    port_ranges: []
    port_lists: []

- name: Remove the description from a port list
  bigip_afm_port_list:
    name: web_ports
    description: ""

- name: Remove a port list
  bigip_afm_port_list:
    name: all_service_ports
    state: absent
'''

RETURN = r'''
description:
  description: The description of the port list.
  returned: changed
  type: str
  sample: Web ports
ports:
  description: The ports of the port list.
  returned: changed
  type: list
  sample: ['80', '443']
port_ranges:
  description: The port ranges of the port list.
  returned: changed
  type: list
  sample: ['8000-8100']
port_lists:
  description: The fully qualified names of the nested port lists.
  returned: changed
  type: list
  sample: ['/Common/web_ports']
'''

from datetime import datetime

from ansible.module_utils.basic import AnsibleModule, env_fallback
from ansible.module_utils.connection import Connection

from ..module_utils.client import F5Client, send_teem
from ..module_utils.common import (
    F5ModuleError, AnsibleF5Parameters, transform_name, fq_name
)
from ..module_utils.compare import cmp_str_with_none


def to_names(values):
    """Reduces API entries, either plain strings or dictionaries, to a list of names."""
    if values is None:
        return None
    result = []
    for item in values:
        if isinstance(item, dict):
            # Reference entries may omit fullPath, so rebuild it from the partition to match the requested names.
            if 'fullPath' in item:
                item = item['fullPath']
            elif 'partition' in item:
                item = '/{0}/{1}'.format(item['partition'], item['name'])
            else:
                item = item.get('name')
        result.append(item)
    return result


def to_entries(values):
    """Builds the API representation of a list of names."""
    return [dict(name=item) for item in values]


class Parameters(AnsibleF5Parameters):
    api_map = {
        'fullPath': 'full_path',
        'portLists': 'port_lists',
    }

    # Ports and port ranges share the ports attribute on the device, see ModuleManager.
    api_attributes = [
        'description',
        'portLists',
    ]

    returnables = [
        'description',
        'ports',
        'port_ranges',
        'port_lists',
    ]

    updatables = [
        'description',
        'ports',
        'port_ranges',
        'port_lists',
    ]


class ApiParameters(Parameters):
    @property
    def ports(self):
        names = to_names(self._values['ports'])
        if names is None:
            return None
        return [item for item in names if '-' not in item]

    @property
    def port_ranges(self):
        names = to_names(self._values['ports'])
        if names is None:
            return None
        return [item for item in names if '-' in item]

    @property
    def port_lists(self):
        return to_names(self._values['port_lists'])


class ModuleParameters(Parameters):
    @property
    def ports(self):
        values = self._values['ports']
        for item in values or []:
            if '-' in item:
                raise F5ModuleError(
                    "The port '{0}' is a range, specify it with the 'port_ranges' option.".format(item)
                )
        return values

    @property
    def port_ranges(self):
        values = self._values['port_ranges']
        for item in values or []:
            if '-' not in item:
                raise F5ModuleError(
                    "The port range '{0}' must be written as 'start-end'.".format(item)
                )
        return values

    @property
    def port_lists(self):
        if self._values['port_lists'] is None:
            return None
        return [fq_name(self.partition, item) for item in self._values['port_lists']]


class Changes(Parameters):
    def to_return(self):
        result = {}
        for returnable in self.returnables:
            result[returnable] = getattr(self, returnable)
        return self._filter_params(result)


class UsableChanges(Changes):
    pass


class ReportableChanges(Changes):
    pass


class Difference(object):
    def __init__(self, want, have=None):
        self.want = want
        self.have = have

    def compare(self, param):
        try:
            result = getattr(self, param)
            return result
        except AttributeError:
            return self.__default(param)

    def __default(self, param):
        attr1 = getattr(self.want, param)
        attr2 = getattr(self.have, param)
        if attr1 != attr2:
            return attr1

    @staticmethod
    def _compare_unordered(want, have):
        if want is None:
            return None
        if set(want) != set(have or []):
            return want
        return None

    @property
    def description(self):
        return cmp_str_with_none(self.want.description, self.have.description)

    @property
    def ports(self):
        return self._compare_unordered(self.want.ports, self.have.ports)

    @property
    def port_ranges(self):
        return self._compare_unordered(self.want.port_ranges, self.have.port_ranges)

    @property
    def port_lists(self):
        return self._compare_unordered(self.want.port_lists, self.have.port_lists)


class ModuleManager(object):
    def __init__(self, *args, **kwargs):
        self.module = kwargs.get('module', None)
        self.connection = kwargs.get('connection', None)
        self.client = F5Client(module=self.module, client=self.connection)
        self.want = ModuleParameters(params=self.module.params)
        self.have = ApiParameters()
        self.changes = UsableChanges()

    def _set_changed_options(self):
        changed = {}
        for key in Parameters.returnables:
            if getattr(self.want, key) is not None:
                changed[key] = getattr(self.want, key)
        if changed:
            self.changes = UsableChanges(params=changed)

    def _update_changed_options(self):
        diff = Difference(self.want, self.have)
        updatables = Parameters.updatables
        changed = dict()
        for k in updatables:
            change = diff.compare(k)
            if change is not None:
                changed[k] = change
        if changed:
            self.changes = UsableChanges(params=changed)
            return True
        return False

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

        reportable = ReportableChanges(params=self.changes.to_return())
        changes = reportable.to_return()
        result.update(**changes)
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

    def should_update(self):
        result = self._update_changed_options()
        if result:
            return True
        return False

    def update(self):
        self.have = self.read_current_from_device()
        if not self.should_update():
            return False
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
        self._set_changed_options()
        if self.module.check_mode:
            return True
        self.create_on_device()
        return True

    def _uri(self):
        return '/mgmt/tm/security/firewall/port-list/{0}'.format(
            transform_name(self.want.partition, self.want.name)
        )

    def _payload(self):
        params = self.changes.api_params()
        if self.changes.ports is None and self.changes.port_ranges is None:
            return params
        # The device keeps ports and ranges in one list, so the part that was not specified must be preserved.
        ports = self.want.ports
        if ports is None:
            ports = self.have.ports or []
        port_ranges = self.want.port_ranges
        if port_ranges is None:
            port_ranges = self.have.port_ranges or []
        params['ports'] = to_entries(ports + port_ranges)
        return params

    def exists(self):
        response = self.client.get(self._uri())
        if response['code'] == 404:
            return False
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])
        return True

    def create_on_device(self):
        params = self._payload()
        params['name'] = self.want.name
        params['partition'] = self.want.partition
        response = self.client.post('/mgmt/tm/security/firewall/port-list', data=params)
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])
        return True

    def update_on_device(self):
        response = self.client.patch(self._uri(), data=self._payload())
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
        return ApiParameters(params=response['contents'])


class ArgumentSpec(object):
    def __init__(self):
        self.supports_check_mode = True
        argument_spec = dict(
            name=dict(required=True),
            description=dict(),
            ports=dict(type='list', elements='str'),
            port_ranges=dict(type='list', elements='str'),
            port_lists=dict(type='list', elements='str'),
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
