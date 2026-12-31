#!/usr/bin/python
# -*- coding: utf-8 -*-
#
# Copyright: (c) 2026, F5 Networks Inc.
# GNU General Public License v3.0 (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function
__metaclass__ = type

DOCUMENTATION = r'''
---
module: bigip_afm_address_list
short_description: Manage AFM firewall address lists on a BIG-IP
description:
  - Manage AFM (Advanced Firewall Manager) firewall address lists on a BIG-IP.
  - Address lists group IP addresses, subnets, address ranges and other address lists so that
    firewall rules can reference them.
version_added: 3.16.0
options:
  name:
    description:
      - Specifies the name of the address list.
    type: str
    required: True
  description:
    description:
      - Description of the address list.
      - To remove the description, set this option to an empty string.
    type: str
  addresses:
    description:
      - IP addresses and subnets in the address list, for example C(10.0.0.1), C(192.168.1.0/24) or C(2001:db8::/64).
      - Ranges are not accepted here, use C(address_ranges) for them.
      - The BIG-IP stores IPv6 addresses compressed and in lower case, so they are written that way before they are
        compared and sent, for example C(2001:DB8::/64) becomes C(2001:db8::/64). IPv4 addresses are used as written.
      - The list replaces the addresses configured on the device, the order is not significant.
      - To remove all addresses, specify an empty list. At least one address, address range or nested address list must
        remain, the BIG-IP does not accept an address list without entries.
      - When not specified, the addresses already on the device are left unchanged.
    type: list
    elements: str
  address_ranges:
    description:
      - IP address ranges in the address list, written as C(start-end), for example C(10.0.0.10-10.0.0.20).
      - The BIG-IP stores ranges together with the addresses, this module manages them separately.
      - IPv6 addresses are written compressed and in lower case, each end of a range separately, as the BIG-IP stores
        them.
      - The list replaces the address ranges configured on the device, the order is not significant.
      - To remove all address ranges, specify an empty list. At least one address, address range or nested address list
        must remain, the BIG-IP does not accept an address list without entries.
      - When not specified, the address ranges already on the device are left unchanged.
    type: list
    elements: str
  address_lists:
    description:
      - Other address lists nested in this address list.
      - Names without a partition are placed in the partition set by C(partition).
      - The list replaces the nested address lists configured on the device, the order is not significant.
      - To remove all nested address lists, specify an empty list. At least one address, address range or nested address
        list must remain, the BIG-IP does not accept an address list without entries.
      - When not specified, the nested address lists already on the device are left unchanged.
    type: list
    elements: str
  partition:
    description:
      - Device partition to manage resources on.
    type: str
    default: Common
  state:
    description:
      - When C(present), ensures the address list exists and matches the specified options.
      - When C(absent), ensures the address list is removed.
      - An address list that is in use by a firewall rule or policy cannot be removed.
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
- name: Create an address list with addresses and subnets
  bigip_afm_address_list:
    name: office_networks
    description: Office networks
    addresses:
      - 10.0.0.1
      - 192.168.1.0/24
    state: present

- name: Create an address list with an address range and a nested address list
  bigip_afm_address_list:
    name: all_offices
    addresses:
      - 172.16.0.0/16
    address_ranges:
      - 10.0.0.10-10.0.0.20
    address_lists:
      - office_networks
      - /Common/partner_networks
    state: present

- name: Replace the addresses and remove all address ranges and nested lists
  bigip_afm_address_list:
    name: all_offices
    addresses:
      - 172.16.0.0/16
      - 172.17.0.0/16
    address_ranges: []
    address_lists: []

- name: Remove the description from an address list
  bigip_afm_address_list:
    name: office_networks
    description: ""

- name: Remove an address list
  bigip_afm_address_list:
    name: all_offices
    state: absent
'''

RETURN = r'''
description:
  description: The description of the address list.
  returned: changed
  type: str
  sample: Office networks
addresses:
  description: The IP addresses and subnets of the address list.
  returned: changed
  type: list
  sample: ['10.0.0.1', '192.168.1.0/24']
address_ranges:
  description: The IP address ranges of the address list.
  returned: changed
  type: list
  sample: ['10.0.0.10-10.0.0.20']
address_lists:
  description: The fully qualified names of the nested address lists.
  returned: changed
  type: list
  sample: ['/Common/office_networks']
'''

import re
from datetime import datetime
from ipaddress import ip_address

from ansible.module_utils.basic import AnsibleModule, env_fallback
from ansible.module_utils.connection import Connection

from ..module_utils.client import F5Client, send_teem
from ..module_utils.common import (
    F5ModuleError, AnsibleF5Parameters, transform_name, fq_name
)
from ..module_utils.compare import cmp_str_with_none


# An address with an optional route domain and an optional prefix length, for example 2001:db8::1%2/64.
ADDRESS_PATTERN = re.compile(r'^([^%/]+)(%\d+)?(/\d+)?$')


def normalize_address(value):
    """Returns an address in the form that the BIG-IP stores it.

    The BIG-IP stores an IPv6 address compressed and in lower case, so 2001:DB8::/64 is stored as 2001:db8::/64. Anything
    else is stored as it is written, so it is returned as it is and the device checks it.
    """
    match = ADDRESS_PATTERN.match(value)
    if not match or ':' not in match.group(1):
        return value
    address, route_domain, prefix = match.groups()
    try:
        compressed = ip_address(u'{0}'.format(address)).compressed
    except ValueError:
        raise F5ModuleError("The address '{0}' is not a valid IPv6 address.".format(value))
    return '{0}{1}{2}'.format(compressed, route_domain or '', prefix or '')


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
        'addressLists': 'address_lists',
    }

    # Addresses and address ranges share the addresses attribute on the device, see ModuleManager.
    api_attributes = [
        'description',
        'addressLists',
    ]

    returnables = [
        'description',
        'addresses',
        'address_ranges',
        'address_lists',
    ]

    updatables = [
        'description',
        'addresses',
        'address_ranges',
        'address_lists',
    ]


class ApiParameters(Parameters):
    @property
    def addresses(self):
        names = to_names(self._values['addresses'])
        if names is None:
            return None
        return [item for item in names if '-' not in item]

    @property
    def address_ranges(self):
        names = to_names(self._values['addresses'])
        if names is None:
            return None
        return [item for item in names if '-' in item]

    @property
    def address_lists(self):
        return to_names(self._values['address_lists'])


class ModuleParameters(Parameters):
    @property
    def addresses(self):
        values = self._values['addresses']
        for item in values or []:
            if '-' in item:
                raise F5ModuleError(
                    "The address '{0}' is a range, specify it with the 'address_ranges' option.".format(item)
                )
        if values is None:
            return None
        return [normalize_address(item) for item in values]

    @property
    def address_ranges(self):
        values = self._values['address_ranges']
        for item in values or []:
            if '-' not in item:
                raise F5ModuleError(
                    "The address range '{0}' must be written as 'start-end'.".format(item)
                )
        if values is None:
            return None
        return ['-'.join(normalize_address(end) for end in item.split('-', 1)) for item in values]

    @property
    def address_lists(self):
        if self._values['address_lists'] is None:
            return None
        return [fq_name(self.partition, item) for item in self._values['address_lists']]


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
    def addresses(self):
        return self._compare_unordered(self.want.addresses, self.have.addresses)

    @property
    def address_ranges(self):
        return self._compare_unordered(self.want.address_ranges, self.have.address_ranges)

    @property
    def address_lists(self):
        return self._compare_unordered(self.want.address_lists, self.have.address_lists)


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
        return '/mgmt/tm/security/firewall/address-list/{0}'.format(
            transform_name(self.want.partition, self.want.name)
        )

    def exists(self):
        response = self.client.get(self._uri())
        if response['code'] == 404:
            return False
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])
        return True

    def _payload(self):
        params = self.changes.api_params()
        if self.changes.addresses is None and self.changes.address_ranges is None:
            return params
        # The device keeps addresses and ranges in one list, so the part that was not specified must be preserved.
        addresses = self.want.addresses
        if addresses is None:
            addresses = self.have.addresses or []
        address_ranges = self.want.address_ranges
        if address_ranges is None:
            address_ranges = self.have.address_ranges or []
        params['addresses'] = to_entries(addresses + address_ranges)
        return params

    def create_on_device(self):
        params = self._payload()
        params['name'] = self.want.name
        params['partition'] = self.want.partition
        response = self.client.post('/mgmt/tm/security/firewall/address-list', data=params)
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
            addresses=dict(type='list', elements='str'),
            address_ranges=dict(type='list', elements='str'),
            address_lists=dict(type='list', elements='str'),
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
