#!/usr/bin/python
# -*- coding: utf-8 -*-
#
# Copyright: (c) 2026, F5 Networks Inc.
# GNU General Public License v3.0 (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function
__metaclass__ = type

DOCUMENTATION = r'''
---
module: bigip_dos_profile
short_description: Manage DoS protection profiles on a BIG-IP
description:
  - Manage DoS protection profiles on a BIG-IP, including the application, network, DNS and SIP DoS settings in them.
  - Network, DNS and SIP vectors are all disabled by default on a new profile. A vector that is not listed in the task
    is left as it is on the device.
version_added: 3.16.0
options:
  name:
    description:
      - Specifies the name of the DoS profile.
    type: str
    required: True
  description:
    description:
      - Description of the DoS profile.
      - To remove the description, set this option to an empty string.
    type: str
  threshold_sensitivity:
    description:
      - Specifies the threshold sensitivity of the profile.
      - Thresholds for detecting attacks are higher when the sensitivity is C(low), and lower when it is C(high).
      - The device default for a new profile is C(medium).
    type: str
    choices:
      - low
      - medium
      - high
  application:
    description:
      - Application DoS settings of the profile.
      - Only the options that are specified are compared and changed.
    type: dict
    suboptions:
      rtbh_enable:
        description:
          - Whether to enable Remote Triggered Black Hole (RTBH) of attacking IP addresses by advertising BGP routes.
        type: bool
      rtbh_duration:
        description:
          - Duration of the RTBH BGP route advertisement, in seconds.
          - The acceptable range is between 0 and 4294967295 inclusive.
        type: int
      scrubbing_enable:
        description:
          - Whether to enable traffic scrubbing during attacks by advertising BGP routes.
        type: bool
      scrubbing_duration:
        description:
          - Duration of the traffic scrubbing BGP route advertisement, in seconds.
          - The acceptable range is between 0 and 4294967295 inclusive.
        type: int
      single_page_application:
        description:
          - Whether the profile supports single page applications.
        type: bool
      trigger_irule:
        description:
          - Whether the system triggers an application DoS iRule event.
        type: bool
  network_vectors:
    description:
      - Network DoS vectors to configure, for example C(tcp-syn-flood), C(udp-flood), C(icmpv4-flood) or C(bad-tcp-chksum).
      - Vectors that are not listed are left unchanged.
      - Setting C(state) of a vector to C(disabled) removes it from the profile.
    type: list
    elements: dict
    suboptions:
      name:
        description:
          - Name of the network vector.
        type: str
        required: True
      state:
        description:
          - State of the vector.
          - A vector that is C(disabled) is removed from the profile.
        type: str
        choices:
          - mitigate
          - detect-only
          - learn-only
          - disabled
        default: mitigate
      threshold_mode:
        description:
          - How the thresholds of the vector are set.
        type: str
        choices:
          - manual
          - stress-based-mitigation
          - fully-automatic
      detection_threshold_eps:
        description:
          - Detection threshold in packets per second, or C(infinite).
        type: str
      detection_threshold_percent:
        description:
          - Percentage increase in the packet rate that is detected as an attack, or C(infinite).
        type: str
      mitigation_threshold_eps:
        description:
          - Mitigation threshold in packets per second, or C(infinite).
        type: str
      auto_blacklist:
        description:
          - Whether to add the sources of an attack to the blacklist automatically.
        type: bool
      bad_actor_detection:
        description:
          - Whether to detect and mitigate bad actors.
        type: bool
      attack_floor:
        description:
          - Lowest packet rate in packets per second that is treated as an attack, or C(infinite).
        type: str
      attack_ceiling:
        description:
          - Highest packet rate in packets per second that is allowed, or C(infinite).
        type: str
      per_source_ip_detection_threshold:
        description:
          - Per source IP detection threshold in packets per second, or C(infinite).
        type: str
      per_source_ip_mitigation_threshold:
        description:
          - Per source IP mitigation threshold in packets per second, or C(infinite).
        type: str
  dns_vectors:
    description:
      - DNS DoS vectors to configure, for example C(a), C(aaaa), C(any), C(axfr), C(dns-malformed) or C(dns-oversize).
      - Vectors that are not listed are left unchanged.
      - Setting C(state) of a vector to C(disabled) removes it from the profile.
    type: list
    elements: dict
    suboptions:
      name:
        description:
          - Name of the DNS vector.
        type: str
        required: True
      state:
        description:
          - State of the vector.
          - A vector that is C(disabled) is removed from the profile.
        type: str
        choices:
          - mitigate
          - detect-only
          - learn-only
          - disabled
        default: mitigate
      threshold_mode:
        description:
          - How the thresholds of the vector are set.
        type: str
        choices:
          - manual
          - stress-based-mitigation
          - fully-automatic
      detection_threshold_eps:
        description:
          - Detection threshold in packets per second, or C(infinite).
        type: str
      detection_threshold_percent:
        description:
          - Percentage increase in the packet rate that is detected as an attack, or C(infinite).
        type: str
      mitigation_threshold_eps:
        description:
          - Mitigation threshold in packets per second, or C(infinite).
        type: str
      auto_blacklist:
        description:
          - Whether to add the sources of an attack to the blacklist automatically.
        type: bool
      bad_actor_detection:
        description:
          - Whether to detect and mitigate bad actors.
        type: bool
      attack_floor:
        description:
          - Lowest packet rate in packets per second that is treated as an attack, or C(infinite).
        type: str
      attack_ceiling:
        description:
          - Highest packet rate in packets per second that is allowed, or C(infinite).
        type: str
      per_source_ip_detection_threshold:
        description:
          - Per source IP detection threshold in packets per second, or C(infinite).
        type: str
      per_source_ip_mitigation_threshold:
        description:
          - Per source IP mitigation threshold in packets per second, or C(infinite).
        type: str
  sip_vectors:
    description:
      - SIP DoS vectors to configure, for example C(invite), C(register), C(options), C(sip-malformed) or C(uri-limit).
      - Vectors that are not listed are left unchanged.
      - Setting C(state) of a vector to C(disabled) removes it from the profile.
    type: list
    elements: dict
    suboptions:
      name:
        description:
          - Name of the SIP vector.
        type: str
        required: True
      state:
        description:
          - State of the vector.
          - A vector that is C(disabled) is removed from the profile.
        type: str
        choices:
          - mitigate
          - detect-only
          - learn-only
          - disabled
        default: mitigate
      threshold_mode:
        description:
          - How the thresholds of the vector are set.
        type: str
        choices:
          - manual
          - stress-based-mitigation
          - fully-automatic
      detection_threshold_eps:
        description:
          - Detection threshold in packets per second, or C(infinite).
        type: str
      detection_threshold_percent:
        description:
          - Percentage increase in the packet rate that is detected as an attack, or C(infinite).
        type: str
      mitigation_threshold_eps:
        description:
          - Mitigation threshold in packets per second, or C(infinite).
        type: str
      auto_blacklist:
        description:
          - Whether to add the sources of an attack to the blacklist automatically.
        type: bool
      bad_actor_detection:
        description:
          - Whether to detect and mitigate bad actors.
        type: bool
      attack_floor:
        description:
          - Lowest packet rate in packets per second that is treated as an attack, or C(infinite).
        type: str
      attack_ceiling:
        description:
          - Highest packet rate in packets per second that is allowed, or C(infinite).
        type: str
      per_source_ip_detection_threshold:
        description:
          - Per source IP detection threshold in packets per second, or C(infinite).
        type: str
      per_source_ip_mitigation_threshold:
        description:
          - Per source IP mitigation threshold in packets per second, or C(infinite).
        type: str
  partition:
    description:
      - Device partition to manage resources on.
    type: str
    default: Common
  state:
    description:
      - When C(present), ensures the profile exists and matches the specified options.
      - When C(absent), ensures the profile is removed.
      - A profile that is used by a virtual server or a firewall context cannot be removed.
    type: str
    choices:
      - present
      - absent
    default: present
notes:
  - Requires the AFM or ASM module to be provisioned on the BIG-IP.
author:
  - F5 Networks (@F5Networks)
'''

EXAMPLES = r'''
- name: Create a DoS profile
  bigip_dos_profile:
    name: web_dos
    description: DoS protection for the web tier
    threshold_sensitivity: high
    state: present

- name: Configure network, DNS and SIP vectors
  bigip_dos_profile:
    name: web_dos
    network_vectors:
      - name: tcp-syn-flood
        state: mitigate
        threshold_mode: manual
        detection_threshold_eps: 2000
        mitigation_threshold_eps: 5000
        bad_actor_detection: true
      - name: udp-flood
        state: detect-only
    dns_vectors:
      - name: aaaa
        state: mitigate
        detection_threshold_eps: 500
    sip_vectors:
      - name: invite
        state: learn-only

- name: Configure the application DoS settings
  bigip_dos_profile:
    name: web_dos
    application:
      single_page_application: true
      trigger_irule: true
      rtbh_enable: true
      rtbh_duration: 600

- name: Turn off a network vector
  bigip_dos_profile:
    name: web_dos
    network_vectors:
      - name: udp-flood
        state: disabled

- name: Remove a DoS profile
  bigip_dos_profile:
    name: web_dos
    state: absent
'''

RETURN = r'''
description:
  description: The description of the DoS profile.
  returned: changed
  type: str
  sample: DoS protection for the web tier
threshold_sensitivity:
  description: The threshold sensitivity of the DoS profile.
  returned: changed
  type: str
  sample: high
application:
  description: The application DoS settings that were changed.
  returned: changed
  type: dict
  sample: {'single_page_application': 'enabled'}
network_vectors:
  description: The network vectors that were created, updated or removed.
  returned: changed
  type: list
  elements: dict
  sample: [{'name': 'tcp-syn-flood', 'change': 'created'}]
dns_vectors:
  description: The DNS vectors that were created, updated or removed.
  returned: changed
  type: list
  elements: dict
  sample: [{'name': 'aaaa', 'change': 'updated'}]
sip_vectors:
  description: The SIP vectors that were created, updated or removed.
  returned: changed
  type: list
  elements: dict
  sample: [{'name': 'invite', 'change': 'removed'}]
'''

from datetime import datetime

from ansible.module_utils.basic import AnsibleModule, env_fallback
from ansible.module_utils.connection import Connection

from ..module_utils.client import F5Client, send_teem
from ..module_utils.common import (
    F5ModuleError, AnsibleF5Parameters, transform_name
)
from ..module_utils.compare import cmp_str_with_none


NETWORK_VECTORS = [
    'bad-icmp-chksum', 'bad-icmp-frame', 'bad-igmp-frame', 'bad-ip-opt', 'bad-ipv6-hop-cnt', 'bad-ipv6-ver',
    'bad-sctp-chksum', 'bad-tcp-chksum', 'bad-tcp-flags-all-clr', 'bad-tcp-flags-all-set', 'bad-ttl-val',
    'bad-udp-chksum', 'bad-udp-hdr', 'bad-ver', 'arp-flood', 'flood', 'igmp-flood', 'igmp-frag-flood', 'ip-bad-src',
    'ip-err-chksum', 'ip-len-gt-l2-len', 'ip-other-frag', 'ip-overlap-frag', 'ip-short-frag', 'ip-uncommon-proto',
    'ip-unk-prot', 'ipv4-mapped-ipv6', 'ipv6-atomic-frag', 'ipv6-bad-src', 'ipv6-len-gt-l2-len', 'ipv6-other-frag',
    'ipv6-overlap-frag', 'ipv6-short-frag', 'l2-len-ggt-ip-len', 'l4-ext-hdrs-go-end', 'land-attack', 'no-l4',
    'no-listener-match', 'non-tcp-connection', 'payload-len-ls-l2-len', 'routing-header-type-0', 'syn-and-fin-set',
    'tcp-ack-flood', 'tcp-hdr-len-gt-l2-len', 'tcp-hdr-len-too-short', 'hdr-len-gt-l2-len', 'hdr-len-too-short',
    'bad-ext-hdr-order', 'ext-hdr-too-large', 'hop-cnt-low', 'host-unreachable', 'icmp-frag', 'icmp-frame-too-large',
    'icmpv4-flood', 'icmpv6-flood', 'ip-frag-flood', 'ip-low-ttl', 'ip-opt-frames', 'ipv6-ext-hdr-frames',
    'ipv6-frag-flood', 'opt-present-with-illegal-len', 'sweep', 'tcp-bad-urg', 'tcp-half-open',
    'tcp-opt-overruns-tcp-hdr', 'tcp-psh-flood', 'tcp-rst-flood', 'tcp-syn-flood', 'tcp-syn-oversize',
    'tcp-synack-flood', 'tcp-window-size', 'tidcmp', 'too-many-ext-hdrs', 'dup-ext-hdr', 'fin-only-set',
    'ether-brdcst-pkt', 'ether-multicst-pkt', 'ether-mac-sa-eq-da', 'udp-flood', 'unk-ipopt-type',
    'unk-tcp-opt-type',
]

DNS_VECTORS = [
    'a', 'aaaa', 'any', 'axfr', 'cname', 'dns-malformed', 'dns-nxdomain-query', 'dns-response-flood', 'dns-oversize',
    'ixfr', 'mx', 'ns', 'other', 'ptr', 'qdcount', 'soa', 'srv', 'txt',
]

SIP_VECTORS = [
    'ack', 'bye', 'cancel', 'invite', 'message', 'notify', 'options', 'other', 'prack', 'publish', 'register',
    'sip-malformed', 'subscribe', 'uri-limit',
]

# Option of the task -> (container of the profile, attribute of the container that holds the vectors, vector names).
VECTOR_FAMILIES = dict(
    network_vectors=('dos-network', 'networkAttackVector', NETWORK_VECTORS),
    dns_vectors=('protocol-dns', 'dnsQueryVector', DNS_VECTORS),
    sip_vectors=('protocol-sip', 'sipAttackVector', SIP_VECTORS),
)

VECTOR_API_NAMES = dict(
    state='state',
    threshold_mode='thresholdMode',
    detection_threshold_eps='rateThreshold',
    detection_threshold_percent='rateIncrease',
    mitigation_threshold_eps='rateLimit',
    auto_blacklist='autoBlacklisting',
    bad_actor_detection='badActor',
    attack_floor='floor',
    attack_ceiling='ceiling',
    per_source_ip_detection_threshold='perSourceIpDetectionPps',
    per_source_ip_mitigation_threshold='perSourceIpLimitPps',
)

VECTOR_BOOLEANS = ['auto_blacklist', 'bad_actor_detection']

# What the device uses when a vector option is not set, and so may leave out of its response.
VECTOR_DEFAULTS = dict(threshold_mode='manual', auto_blacklist='disabled', bad_actor_detection='disabled')

APPLICATION_API_NAMES = dict(
    rtbh_enable='rtbhEnable',
    rtbh_duration='rtbhDurationSec',
    scrubbing_enable='scrubbingEnable',
    scrubbing_duration='scrubbingDurationSec',
    single_page_application='singlePageApplication',
    trigger_irule='triggerIrule',
)

APPLICATION_BOOLEANS = ['rtbh_enable', 'scrubbing_enable', 'single_page_application', 'trigger_irule']

APPLICATION_DEFAULTS = dict(
    rtbh_enable='disabled', scrubbing_enable='disabled', single_page_application='disabled', trigger_irule='disabled'
)


def to_enabled(value):
    return 'enabled' if value else 'disabled'


def normalize_module_vector(vector):
    """Reduces a vector given in the task to the options that were specified, as strings."""
    result = dict(name=vector['name'], state=vector.get('state') or 'mitigate')
    for key in VECTOR_API_NAMES:
        value = vector.get(key)
        if value is None or key == 'state':
            continue
        result[key] = to_enabled(value) if key in VECTOR_BOOLEANS else str(value)
    return result


def normalize_api_vector(vector):
    """Reduces a vector read from the device to the same form as normalize_module_vector."""
    result = dict(name=vector['name'])
    for key, api_key in VECTOR_API_NAMES.items():
        if vector.get(api_key) is not None:
            result[key] = str(vector[api_key])
    return result


def diff_vector(want, have):
    """Returns the options of a wanted vector that differ from the vector on the device."""
    changes = {}
    for key in VECTOR_API_NAMES:
        if key not in want:
            continue
        current = have.get(key, VECTOR_DEFAULTS.get(key))
        if want[key] != current:
            changes[key] = want[key]
    return changes


def build_vector_payload(changes):
    """Builds the API attributes for the changed vector options."""
    payload = {}
    for key, value in changes.items():
        if key not in VECTOR_BOOLEANS and key not in ('state', 'threshold_mode') and value.isdigit():
            value = int(value)
        payload[VECTOR_API_NAMES[key]] = value
    return payload


def normalize_module_application(application):
    """Reduces the application settings given in the task to the options that were specified."""
    result = {}
    for key in APPLICATION_API_NAMES:
        value = (application or {}).get(key)
        if value is None:
            continue
        result[key] = to_enabled(value) if key in APPLICATION_BOOLEANS else str(value)
    return result


def normalize_api_application(application):
    """Reduces the application settings read from the device to the same form as normalize_module_application."""
    result = {}
    for key, api_key in APPLICATION_API_NAMES.items():
        if application.get(api_key) is not None:
            result[key] = str(application[api_key])
    return result


def diff_application(want, have):
    """Returns the application settings that differ from the settings on the device."""
    return dict((key, value) for key, value in want.items() if value != have.get(key, APPLICATION_DEFAULTS.get(key)))


def build_application_payload(changes):
    """Builds the API attributes for the changed application settings."""
    payload = {}
    for key, value in changes.items():
        if key not in APPLICATION_BOOLEANS:
            value = int(value)
        payload[APPLICATION_API_NAMES[key]] = value
    return payload


class Parameters(AnsibleF5Parameters):
    api_map = {
        'fullPath': 'full_path',
        'thresholdSensitivity': 'threshold_sensitivity',
    }

    api_attributes = [
        'description',
        'thresholdSensitivity',
    ]

    returnables = [
        'description',
        'threshold_sensitivity',
    ]

    updatables = [
        'description',
        'threshold_sensitivity',
    ]


class ApiParameters(Parameters):
    pass


class ModuleParameters(Parameters):
    @property
    def application(self):
        if self._values['application'] is None:
            return None
        return normalize_module_application(self._values['application'])

    def vectors(self, option):
        vectors = self._values[option]
        if vectors is None:
            return None
        valid = VECTOR_FAMILIES[option][2]
        names = [vector['name'] for vector in vectors]
        for name in names:
            if name not in valid:
                raise F5ModuleError(
                    "The vector '{0}' is not valid for '{1}', it must be one of: {2}".format(
                        name, option, ', '.join(valid)
                    )
                )
            if names.count(name) > 1:
                raise F5ModuleError("The vector '{0}' is listed more than once in '{1}'.".format(name, option))
        return [normalize_module_vector(vector) for vector in vectors]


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

    @property
    def threshold_sensitivity(self):
        if self.want.threshold_sensitivity is None:
            return None
        if self.want.threshold_sensitivity != (self.have.threshold_sensitivity or 'medium'):
            return self.want.threshold_sensitivity


class ModuleManager(object):
    def __init__(self, *args, **kwargs):
        self.module = kwargs.get('module', None)
        self.connection = kwargs.get('connection', None)
        self.client = F5Client(module=self.module, client=self.connection)
        self.want = ModuleParameters(params=self.module.params)
        self.have = ApiParameters()
        self.changes = UsableChanges()
        self.report = {}
        self.vector_plans = {}
        self.application_plan = None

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
        result.update(self.report)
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
        profile_changed = self.should_update()
        self.plan_children(exists=True)
        if not profile_changed and not self.report:
            return False
        if self.module.check_mode:
            return True
        if profile_changed:
            self.update_on_device()
        self.apply_children()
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
        self.plan_children(exists=False)
        if self.module.check_mode:
            return True
        self.create_on_device()
        self.apply_children()
        return True

    def plan_children(self, exists):
        """Works out what has to change in the application settings and in the vectors of the profile."""
        self.report = {}
        self.vector_plans = {}
        self.application_plan = None

        application = self.want.application
        if application:
            have = self.read_application_from_device() if exists else None
            changes = diff_application(application, normalize_api_application(have or {}))
            if changes:
                self.application_plan = dict(changes=changes, exists=have is not None)
                self.report['application'] = changes

        for option in VECTOR_FAMILIES:
            vectors = self.want.vectors(option)
            if not vectors:
                continue
            raw_items = self.read_vectors_from_device(option) if exists else None
            items, report = self.plan_vectors(vectors, raw_items or [])
            if report:
                self.vector_plans[option] = dict(items=items, exists=raw_items is not None)
                self.report[option] = report

    def plan_vectors(self, vectors, raw_items):
        items = dict((item['name'], item) for item in raw_items)
        report = []
        for vector in vectors:
            name = vector['name']
            if vector['state'] == 'disabled':
                if name in items:
                    del items[name]
                    report.append(dict(name=name, change='removed'))
                continue
            if name not in items:
                items[name] = dict(name=name, **build_vector_payload(
                    dict((key, value) for key, value in vector.items() if key != 'name')
                ))
                report.append(dict(name=name, change='created'))
                continue
            changes = diff_vector(vector, normalize_api_vector(items[name]))
            if changes:
                items[name].update(build_vector_payload(changes))
                report.append(dict(name=name, change='updated'))
        return list(items.values()), report

    def apply_children(self):
        if self.application_plan:
            self.write_application_to_device(self.application_plan)
        for option, plan in self.vector_plans.items():
            self.write_vectors_to_device(option, plan)

    def _uri(self):
        return '/mgmt/tm/security/dos/profile/{0}'.format(
            transform_name(self.want.partition, self.want.name)
        )

    def _container_uri(self, container):
        return '{0}/{1}'.format(self._uri(), container)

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
        response = self.client.post('/mgmt/tm/security/dos/profile', data=params)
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

    def _read_container(self, container):
        """Returns the container of a profile, or None when the profile does not have it yet."""
        response = self.client.get('{0}/{1}'.format(self._container_uri(container), self.want.name))
        if response['code'] == 404:
            return None
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])
        return response['contents']

    def _create_container(self, container, params=None):
        data = dict(params or {}, name=self.want.name)
        response = self.client.post('{0}/'.format(self._container_uri(container)), data=data)
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])

    def _update_container(self, container, params):
        response = self.client.patch('{0}/{1}'.format(self._container_uri(container), self.want.name), data=params)
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])

    def read_application_from_device(self):
        return self._read_container('application')

    def write_application_to_device(self, plan):
        params = build_application_payload(plan['changes'])
        if plan['exists']:
            self._update_container('application', params)
        else:
            self._create_container('application', params)

    def read_vectors_from_device(self, option):
        container, attribute, dummy = VECTOR_FAMILIES[option]
        contents = self._read_container(container)
        if contents is None:
            return None
        return contents.get(attribute, [])

    def write_vectors_to_device(self, option, plan):
        container, attribute, dummy = VECTOR_FAMILIES[option]
        if not plan['exists']:
            self._create_container(container)
        # The device keeps the vectors in one list that is replaced as a whole.
        self._update_container(container, {attribute: plan['items']})


class ArgumentSpec(object):
    def __init__(self):
        self.supports_check_mode = True
        vector_spec = dict(
            type='list',
            elements='dict',
            options=dict(
                name=dict(required=True),
                state=dict(default='mitigate', choices=['mitigate', 'detect-only', 'learn-only', 'disabled']),
                threshold_mode=dict(choices=['manual', 'stress-based-mitigation', 'fully-automatic']),
                detection_threshold_eps=dict(),
                detection_threshold_percent=dict(),
                mitigation_threshold_eps=dict(),
                auto_blacklist=dict(type='bool'),
                bad_actor_detection=dict(type='bool'),
                attack_floor=dict(),
                attack_ceiling=dict(),
                per_source_ip_detection_threshold=dict(),
                per_source_ip_mitigation_threshold=dict(),
            )
        )
        argument_spec = dict(
            name=dict(required=True),
            description=dict(),
            threshold_sensitivity=dict(choices=['low', 'medium', 'high']),
            application=dict(
                type='dict',
                options=dict(
                    rtbh_enable=dict(type='bool'),
                    rtbh_duration=dict(type='int'),
                    scrubbing_enable=dict(type='bool'),
                    scrubbing_duration=dict(type='int'),
                    single_page_application=dict(type='bool'),
                    trigger_irule=dict(type='bool'),
                )
            ),
            network_vectors=vector_spec,
            dns_vectors=vector_spec,
            sip_vectors=vector_spec,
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
