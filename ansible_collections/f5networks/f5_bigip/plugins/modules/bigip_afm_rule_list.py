#!/usr/bin/python
# -*- coding: utf-8 -*-
#
# Copyright: (c) 2026, F5 Networks Inc.
# GNU General Public License v3.0 (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function
__metaclass__ = type

DOCUMENTATION = r'''
---
module: bigip_afm_rule_list
short_description: Manage AFM firewall rule lists and their rules on a BIG-IP
description:
  - Manage AFM (Advanced Firewall Manager) firewall rule lists and the rules inside them on a BIG-IP.
  - Rule lists are reusable sets of firewall rules that policies can reference.
  - Rules are managed in the order they are listed, a new rule is placed right after the rule listed before it.
version_added: 3.16.0
options:
  name:
    description:
      - Specifies the name of the rule list.
    type: str
    required: True
  description:
    description:
      - Description of the rule list.
      - To remove the description, set this option to an empty string.
    type: str
  rules:
    description:
      - Rules to manage in the rule list.
      - Rules that exist in the rule list but are not listed are left unchanged, unless C(purge_rules) is C(true).
      - Rules that are listed but out of order on the device are moved to follow the order given here.
      - Only the rule options that are specified are compared and changed.
    type: list
    elements: dict
    suboptions:
      name:
        description:
          - Name of the rule.
        type: str
        required: True
      state:
        description:
          - When C(present), ensures the rule exists and matches the specified options.
          - When C(absent), ensures the rule is removed from the rule list.
        type: str
        choices:
          - present
          - absent
        default: present
      action:
        description:
          - Action to take on traffic that matches the rule.
        type: str
        choices:
          - accept
          - accept-decisively
          - drop
          - reject
      description:
        description:
          - Description of the rule.
          - To remove the description, set this option to an empty string.
        type: str
      ip_protocol:
        description:
          - IP protocol the rule applies to, for example C(any), C(tcp), C(udp) or C(icmp).
          - The device default is C(any).
        type: str
      log:
        description:
          - Whether matching traffic is logged.
          - The device default is C(false).
        type: bool
      status:
        description:
          - Whether the rule is enforced.
          - The device default is C(enabled).
        type: str
        choices:
          - enabled
          - disabled
      source:
        description:
          - Traffic sources the rule matches.
          - Each list replaces the values on the device, the order is not significant.
          - To remove all values of a list, specify an empty list.
        type: dict
        suboptions:
          addresses:
            description:
              - IP addresses, subnets or ranges, for example C(10.0.0.1), C(192.168.1.0/24) or C(10.0.0.10-10.0.0.20).
            type: list
            elements: str
          address_lists:
            description:
              - Address lists, for example ones managed with C(bigip_afm_address_list).
              - Names without a partition are placed in the partition set by C(partition).
            type: list
            elements: str
          ports:
            description:
              - Ports or port ranges, for example C(80) or C(8000-8100).
            type: list
            elements: str
          port_lists:
            description:
              - Port lists.
              - Names without a partition are placed in the partition set by C(partition).
            type: list
            elements: str
          vlans:
            description:
              - VLANs the traffic arrives on.
              - Names without a partition are placed in the partition set by C(partition).
            type: list
            elements: str
      destination:
        description:
          - Traffic destinations the rule matches.
          - Each list replaces the values on the device, the order is not significant.
          - To remove all values of a list, specify an empty list.
        type: dict
        suboptions:
          addresses:
            description:
              - IP addresses, subnets or ranges, for example C(10.0.0.1), C(192.168.1.0/24) or C(10.0.0.10-10.0.0.20).
            type: list
            elements: str
          address_lists:
            description:
              - Address lists, for example ones managed with C(bigip_afm_address_list).
              - Names without a partition are placed in the partition set by C(partition).
            type: list
            elements: str
          ports:
            description:
              - Ports or port ranges, for example C(80) or C(8000-8100).
            type: list
            elements: str
          port_lists:
            description:
              - Port lists.
              - Names without a partition are placed in the partition set by C(partition).
            type: list
            elements: str
  purge_rules:
    description:
      - When C(true), rules in the rule list that are not listed in C(rules) are removed.
      - Has no effect when C(rules) is not specified.
    type: bool
    default: false
  partition:
    description:
      - Device partition to manage resources on.
    type: str
    default: Common
  state:
    description:
      - When C(present), ensures the rule list exists and matches the specified options.
      - When C(absent), ensures the rule list and its rules are removed.
      - A rule list that is used by a firewall policy cannot be removed.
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
- name: Create a rule list with rules
  bigip_afm_rule_list:
    name: web_rules
    description: Common web rules
    rules:
      - name: allow_web
        action: accept
        ip_protocol: tcp
        log: true
        source:
          addresses:
            - 10.1.1.0/24
        destination:
          ports:
            - 80
            - 443
      - name: block_bad_hosts
        action: drop
        source:
          address_lists:
            - bad_hosts
    state: present

- name: Change a rule and remove another one
  bigip_afm_rule_list:
    name: web_rules
    rules:
      - name: block_bad_hosts
        action: reject
        status: disabled
      - name: allow_web
        state: absent

- name: Make the rule list contain exactly the listed rules, in this order
  bigip_afm_rule_list:
    name: web_rules
    purge_rules: true
    rules:
      - name: allow_dns
        action: accept
        ip_protocol: udp
        destination:
          ports:
            - 53
      - name: block_all
        action: drop

- name: Remove a rule list
  bigip_afm_rule_list:
    name: web_rules
    state: absent
'''

RETURN = r'''
description:
  description: The description of the rule list.
  returned: changed
  type: str
  sample: Common web rules
rules:
  description: The rules that were created, updated, moved or removed.
  returned: changed
  type: list
  elements: dict
  contains:
    name:
      description: Name of the rule.
      returned: always
      type: str
      sample: allow_web
    change:
      description: What was done to the rule.
      returned: always
      type: str
      sample: created
'''

from datetime import datetime

from ansible.module_utils.basic import AnsibleModule, env_fallback
from ansible.module_utils.connection import Connection

from ..module_utils.client import F5Client, send_teem
from ..module_utils.common import (
    F5ModuleError, AnsibleF5Parameters, transform_name, fq_name
)
from ..module_utils.compare import cmp_str_with_none


RULE_SCALARS = ['action', 'description', 'ip_protocol', 'log', 'status']

RULE_API_NAMES = dict(ip_protocol='ipProtocol')

# What the device uses when a rule option is not set, and so may leave out of its response.
RULE_DEFAULTS = dict(ip_protocol='any', log='no', status='enabled')

# Rule endpoint option -> (API attribute, whether the API expects a list of {name: value} entries).
RULE_ENDPOINT_KEYS = dict(
    addresses=('addresses', True),
    address_lists=('addressLists', False),
    ports=('ports', True),
    port_lists=('portLists', False),
    vlans=('vlans', False),
)

RULE_SIDES = ['source', 'destination']

QUALIFIED_ENDPOINT_KEYS = ['address_lists', 'port_lists', 'vlans']


def to_names(values):
    """Reduces API entries, either plain strings or dictionaries, to a list of names."""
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


def normalize_module_rule(rule, partition):
    """Reduces a rule given in the task to the options that were specified."""
    result = dict(name=rule['name'], state=rule.get('state') or 'present')
    for key in RULE_SCALARS:
        value = rule.get(key)
        if value is None:
            continue
        if key == 'log':
            value = 'yes' if value else 'no'
        result[key] = value
    for side in RULE_SIDES:
        side_values = {}
        for key, value in (rule.get(side) or {}).items():
            if value is None:
                continue
            if key in QUALIFIED_ENDPOINT_KEYS:
                value = [fq_name(partition, item) for item in value]
            side_values[key] = value
        if side_values:
            result[side] = side_values
    return result


def normalize_api_rule(rule):
    """Reduces a rule read from the device to the same form as normalize_module_rule."""
    result = dict(name=rule['name'])
    for key in RULE_SCALARS:
        value = rule.get(RULE_API_NAMES.get(key, key))
        if value is not None:
            result[key] = value
    for side in RULE_SIDES:
        side_values = {}
        for key, (api_key, dummy) in RULE_ENDPOINT_KEYS.items():
            if api_key in (rule.get(side) or {}):
                side_values[key] = to_names(rule[side][api_key])
        if side_values:
            result[side] = side_values
    return result


def diff_rule(want, have):
    """Returns the options of a wanted rule that differ from the rule on the device."""
    changes = {}
    for key in RULE_SCALARS:
        if key not in want:
            continue
        current = have.get(key, RULE_DEFAULTS.get(key))
        if key == 'description' and not want[key] and not current:
            continue
        if want[key] != current:
            changes[key] = want[key]
    for side in RULE_SIDES:
        for key, value in want.get(side, {}).items():
            current = have.get(side, {}).get(key) or []
            if set(value) != set(current):
                changes.setdefault(side, {})[key] = value
    return changes


def build_rule_payload(want, have, changes):
    """Builds the API attributes for the changed rule options."""
    payload = {}
    for key in RULE_SCALARS:
        if key in changes:
            payload[RULE_API_NAMES.get(key, key)] = changes[key]
    for side in changes:
        if side in RULE_SIDES:
            # The nested attribute may be replaced as a whole, so values that are not changing are sent along.
            payload[side] = {}
            for key, (api_key, as_entries) in RULE_ENDPOINT_KEYS.items():
                value = want.get(side, {}).get(key)
                if value is None:
                    value = have.get(side, {}).get(key)
                if value is None:
                    continue
                payload[side][api_key] = [dict(name=item) for item in value] if as_entries else value
    return payload


class Parameters(AnsibleF5Parameters):
    api_map = {
        'fullPath': 'full_path',
    }

    api_attributes = [
        'description',
    ]

    returnables = [
        'description',
    ]

    updatables = [
        'description',
    ]


class ApiParameters(Parameters):
    pass


class ModuleParameters(Parameters):
    @property
    def rules(self):
        rules = self._values['rules']
        if rules is None:
            return None
        names = [rule['name'] for rule in rules]
        for name in names:
            if names.count(name) > 1:
                raise F5ModuleError("The rule '{0}' is listed more than once.".format(name))
        return [normalize_module_rule(rule, self.partition) for rule in rules]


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

    @property
    def description(self):
        return cmp_str_with_none(self.want.description, self.have.description)


class ModuleManager(object):
    def __init__(self, *args, **kwargs):
        self.module = kwargs.get('module', None)
        self.connection = kwargs.get('connection', None)
        self.client = F5Client(module=self.module, client=self.connection)
        self.want = ModuleParameters(params=self.module.params)
        self.have = ApiParameters()
        self.changes = UsableChanges()
        self.rule_changes = []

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
        if self.rule_changes:
            result['rules'] = self.rule_changes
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
        rule_list_changed = self.should_update()
        plan = self.plan_rules(self.read_rules_from_device())
        if not rule_list_changed and not plan:
            return False
        if self.module.check_mode:
            self.rule_changes = self.report_rules(plan)
            return True
        if rule_list_changed:
            self.update_on_device()
        self.apply_rules(plan)
        self.rule_changes = self.report_rules(plan)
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
        plan = self.plan_rules([])
        self.rule_changes = self.report_rules(plan)
        if self.module.check_mode:
            return True
        self.create_on_device()
        self.apply_rules(plan)
        return True

    def plan_rules(self, have_rules):
        """Works out the steps needed to make the rules on the device match the rules in the task."""
        want_rules = self.want.rules
        if want_rules is None:
            return []
        have_by_name = dict((rule['name'], rule) for rule in have_rules)
        order = [rule['name'] for rule in have_rules]
        plan = []

        for rule in want_rules:
            if rule['state'] == 'absent' and rule['name'] in have_by_name:
                plan.append(dict(step='delete', name=rule['name']))
                order.remove(rule['name'])
        if self.want.purge_rules:
            listed = [rule['name'] for rule in want_rules]
            for name in [item for item in order if item not in listed]:
                plan.append(dict(step='delete', name=name))
                order.remove(name)

        wanted_order = []
        for rule in [item for item in want_rules if item['state'] == 'present']:
            name = rule['name']
            previous = wanted_order[-1] if wanted_order else None
            wanted_order.append(name)
            if name not in have_by_name:
                plan.append(dict(step='create', name=name, rule=rule, have={}, previous=previous))
                if previous is None:
                    order.append(name)
                else:
                    order.insert(order.index(previous) + 1, name)
                continue
            changes = diff_rule(rule, have_by_name[name])
            if changes:
                plan.append(dict(step='update', name=name, rule=rule, have=have_by_name[name], changes=changes))

        for index in range(1, len(wanted_order)):
            name, previous = wanted_order[index], wanted_order[index - 1]
            if order.index(name) < order.index(previous):
                plan.append(dict(step='move', name=name, previous=previous))
                order.remove(name)
                order.insert(order.index(previous) + 1, name)
        return plan

    def report_rules(self, plan):
        change_names = dict(delete='removed', create='created', update='updated', move='moved')
        return [dict(name=item['name'], change=change_names[item['step']]) for item in plan]

    def apply_rules(self, plan):
        for item in plan:
            if item['step'] == 'delete':
                self.delete_rule_on_device(item['name'])
            elif item['step'] == 'create':
                self.create_rule_on_device(item)
            elif item['step'] == 'update':
                self.update_rule_on_device(item)
            else:
                self.move_rule_on_device(item)

    def _uri(self):
        return '/mgmt/tm/security/firewall/rule-list/{0}'.format(
            transform_name(self.want.partition, self.want.name)
        )

    def _rule_uri(self, name):
        return '{0}/rules/{1}'.format(self._uri(), transform_name('', name))

    def exists(self):
        response = self.client.get(self._uri())
        if response['code'] == 404:
            return False
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])
        return True

    def create_on_device(self):
        params = self.changes.api_params()
        params['name'] = self.want.name
        params['partition'] = self.want.partition
        response = self.client.post('/mgmt/tm/security/firewall/rule-list', data=params)
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])
        return True

    def update_on_device(self):
        response = self.client.patch(self._uri(), data=self.changes.api_params())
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

    def read_rules_from_device(self):
        response = self.client.get('{0}/rules'.format(self._uri()))
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])
        return [normalize_api_rule(item) for item in response['contents'].get('items', [])]

    def create_rule_on_device(self, item):
        params = build_rule_payload(item['rule'], item['have'], diff_rule(item['rule'], item['have']))
        params['name'] = item['name']
        # The device rejects a rule that is added without a placement.
        params['placeAfter'] = item['previous'] if item['previous'] is not None else 'last'
        response = self.client.post('{0}/rules'.format(self._uri()), data=params)
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])

    def update_rule_on_device(self, item):
        params = build_rule_payload(item['rule'], item['have'], item['changes'])
        response = self.client.patch(self._rule_uri(item['name']), data=params)
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])

    def move_rule_on_device(self, item):
        response = self.client.patch(self._rule_uri(item['name']), data=dict(placeAfter=item['previous']))
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])

    def delete_rule_on_device(self, name):
        response = self.client.delete(self._rule_uri(name))
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])


class ArgumentSpec(object):
    def __init__(self):
        self.supports_check_mode = True
        endpoint_spec = dict(
            addresses=dict(type='list', elements='str'),
            address_lists=dict(type='list', elements='str'),
            ports=dict(type='list', elements='str'),
            port_lists=dict(type='list', elements='str'),
        )
        source_spec = dict(endpoint_spec, vlans=dict(type='list', elements='str'))
        argument_spec = dict(
            name=dict(required=True),
            description=dict(),
            rules=dict(
                type='list',
                elements='dict',
                options=dict(
                    name=dict(required=True),
                    state=dict(default='present', choices=['present', 'absent']),
                    action=dict(choices=['accept', 'accept-decisively', 'drop', 'reject']),
                    description=dict(),
                    ip_protocol=dict(),
                    log=dict(type='bool'),
                    status=dict(choices=['enabled', 'disabled']),
                    source=dict(type='dict', options=source_spec),
                    destination=dict(type='dict', options=endpoint_spec),
                )
            ),
            purge_rules=dict(type='bool', default=False),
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
