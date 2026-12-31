# -*- coding: utf-8 -*-
#
# Copyright: (c) 2026, F5 Networks Inc.
# GNU General Public License v3.0 (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import (absolute_import, division, print_function)
__metaclass__ = type

import copy
import json
import os
import shutil
import tempfile

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.f5networks.f5_bigip.plugins.modules import bigip_saml_config
from ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_saml_config import (
    ArgumentSpec, BUSY_DELAY, BUSY_RETRIES, ModuleManager, ModuleParameters, build_payload, check_options, diff_settings, ITEMS, normalize_api_settings,
    normalize_metadata, normalize_module_settings, normalize_value, PATHS, read_item, report_settings, SETTINGS,
    settings_for, TYPES, to_names
)
from ansible_collections.f5networks.f5_bigip.plugins.module_utils.common import F5ModuleError
from ansible_collections.f5networks.f5_bigip.tests.compat import unittest
from ansible_collections.f5networks.f5_bigip.tests.compat.mock import call, Mock, MagicMock, patch
from ansible_collections.f5networks.f5_bigip.tests.modules.utils import (
    set_module_args, fail_json, exit_json, AnsibleExitJson, AnsibleFailJson
)


fixture_path = os.path.join(os.path.dirname(__file__), 'fixtures')
fixture_data = {}

LANDING = '%{session.server.landinguri}'


def load_fixture(name):
    path = os.path.join(fixture_path, name)

    if path in fixture_data:
        return copy.deepcopy(fixture_data[path])

    with open(path) as f:
        data = f.read()

    try:
        data = json.loads(data)
    except Exception:
        pass

    fixture_data[path] = data
    return copy.deepcopy(data)


# Per kind of object: the name of the object in the fixture, the fixture, and task options that are the same as the
# settings in the fixture.
CASES = dict(
    idp_connector=('my_idp', 'load_saml_idp_connector.json', dict(
        description='Corporate IdP',
        location_specific=False,
        entity_id='https://idp.example.com/saml',
        sso_binding='http-redirect',
        sso_uri='https://idp.example.com/saml/sso',
        idp_certificate='idp_signing.crt',
        secondary_idp_certificate='idp_signing_new.crt',
        identity_location='attribute',
        identity_location_attribute='uid',
        want_authn_request_signed=True,
        want_detached_signature=True,
        signature_type='rsa-sha384',
        name_qualifier='corporate',
        single_logout_uri='https://idp.example.com/saml/slo',
        single_logout_response_uri='https://idp.example.com/saml/slo-response',
        artifact_resolution_service_addr='192.0.2.10',
        artifact_resolution_service_port=8443,
        artifact_resolution_service_url='https://idp.example.com:8443/saml/resolve',
        sign_artifact_resolution_rq=True,
        serverssl_profile_name='serverssl',
        basic_auth_username='resolver',
    )),
    sp_service=('my_sp', 'load_saml_sp_service.json', dict(
        description='Portal SP',
        location_specific=False,
        entity_id='https://portal.example.com/sp',
        assertion_consumer_binding='http-post',
        want_assertion_signed=True,
        want_assertion_encrypted=True,
        is_authn_request_signed=False,
        sp_certificate='sp.crt',
        sp_signkey='sp.key',
        sp_decryption_cert='sp.crt',
        sp_decryption_key='sp.key',
        sp_host='portal.example.com',
        sp_scheme='https',
        relay_state='https://portal.example.com/',
        provider_name='Portal',
        name_id_policy_format='urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
        name_id_policy_allow_create=True,
        name_id_policy_sp_name_qualifier='portal',
        force_authn=False,
        idp_connectors=[
            dict(name='my_idp', idp_matching_source=LANDING, idp_matching_value='/*corporate'),
            dict(name='partner_idp', idp_matching_source=LANDING, idp_matching_value='/*partner'),
        ],
        auth_context_class_list='my_classes',
        auth_context_comparison_method='minimum',
        auth_context_methods=[
            'urn:oasis:names:tc:SAML:2.0:ac:classes:Password', 'urn:oasis:names:tc:SAML:2.0:ac:classes:Kerberos'
        ],
        attribute_consuming_services=[dict(name='my_attributes', attribute_consuming_service_index=3)],
        default_attribute_consuming_service='my_attributes',
    )),
    sp_connector=('my_sp_connector', 'load_saml_sp_connector.json', dict(
        description='Partner SP',
        location_specific=False,
        entity_id='https://partner.example.com/sp',
        assertion_consumer_services=[
            dict(index=0, binding='http-post', is_default=True, uri='https://partner.example.com/acs'),
            dict(index=1, binding='http-artifact', is_default=False, uri='https://partner.example.com/acs-artifact'),
        ],
        encryption_type='aes256',
        is_authn_request_signed=False,
        relay_state='https://partner.example.com/',
        signature_type='rsa-sha512',
        single_logout_uri='https://partner.example.com/slo',
        single_logout_response_uri='https://partner.example.com/slo-response',
        sp_certificate='partner.crt',
        sp_encryption_certificate='partner_enc.crt',
        sp_location='internal-multi-domain',
        multi_domain_location='https://application.example.com',
        sp_name_qualifier='partner',
        want_assertion_encrypted=True,
        want_assertion_signed=True,
        want_response_signed=True,
    )),
    idp_service=('my_idp_service', 'load_saml_idp_service.json', dict(
        description='Corporate IdP service',
        location_specific=False,
        entity_id='https://idp.example.com/idp',
        apm_log_config='default-log-setting',
        artifact_resolution_service_name='my_artifacts',
        assertion_validity=300,
        attributes=[
            dict(name='department', name_format='basic', encrypt=True, encryption_type='aes256', multi_values=[
                '%{session.ad.last.attr.division}', '%{session.ad.last.attr.department}'
            ]),
            dict(name='mail', name_format='uri', encrypt=False),
        ],
        auth_context_method='urn:oasis:names:tc:SAML:2.0:ac:classes:Kerberos',
        encrypt_subject=True,
        encryption_type_subject='aes192',
        idp_certificate='idp.crt',
        idp_certificate_session_var='%{session.custom.cert}',
        idp_host='idp.example.com',
        idp_scheme='http',
        idp_signkey='idp.key',
        idp_signkey_session_var='%{session.custom.key}',
        key_transport_algorithm='rsa-v1.5',
        log_level='debug',
        name_qualifier='corporate',
        saml_profiles=['ecp', 'web-browser-sso'],
        sp_connectors=['other_sp_connector', 'my_sp_connector'],
        subject_type='persistent',
        subject_value='%{session.logon.last.email}',
    )),
    saml_resource=('my_resource', 'load_saml_resource.json', dict(
        description='Partner resource',
        location_specific=False,
        customization_group='my_group',
        publish_on_webtop=False,
        sso_config_saml='my_idp_service',
    )),
    artifact_resolution_service=('my_artifacts', 'load_saml_artifact_resolution_service.json', dict(
        description='Artifact resolution',
        location_specific=False,
        artifact_resolution_service_host='bigip.example.com',
        artifact_resolution_service_port=8443,
        artifact_send_method='http-post',
        artifact_validity=120,
        basic_auth_username='resolver',
        virtual_server_name='my_vs',
        want_artifact_resolution_rq_signed=False,
    )),
    attribute_consuming_service=('my_attributes', 'load_saml_attribute_consuming_service.json', dict(
        service_name='Portal',
        service_description='Attributes that the portal requests',
        attributes=[
            dict(name='department', attribute_name='department', is_required=False,
                 name_format='urn:oasis:names:tc:SAML:2.0:attrname-format:basic'),
            dict(name='mail', attribute_name='urn:oid:0.9.2342.19200300.100.1.3', friendly_name='mail',
                 is_required=True, name_format='urn:oasis:names:tc:SAML:2.0:attrname-format:uri'),
        ],
    )),
    auth_context_class_list=('my_classes', 'load_saml_auth_context_class_list.json', dict(
        description='Portal classes',
        classes=[
            dict(name='kerberos', order=2, value='urn:oasis:names:tc:SAML:2.0:ac:classes:Kerberos'),
            dict(name='password', order=1, value='urn:oasis:names:tc:SAML:2.0:ac:classes:Password'),
        ],
    )),
    sp_automation=('my_sp_automation', 'load_saml_sp_automation.json', dict(
        description='Partner SP automation',
        dns_resolver_name='my_resolver',
        frequency=30,
        metadata_urls=['https://other.example.com/metadata.xml', 'https://partner.example.com/metadata.xml'],
        serverssl_profile_name='serverssl',
        sp_obj_name_tag='auto',
        sso_config_saml='my_idp_service',
    )),
    idp_automation=('my_idp_automation', 'load_saml_idp_automation.json', dict(
        aaa_saml_server='my_sp',
        connection_properties=[dict(name='default', dns_resolver_name='my_resolver', serverssl_profile_name='serverssl')],
        description='Corporate IdP automation',
        frequency=45,
        idp_matching_source=LANDING,
        idp_obj_name_tag='auto',
        metadata_matching_tag='entityID',
        metadata_urls=['https://idp2.example.com/metadata.xml', 'https://idp.example.com/metadata.xml'],
    )),
)


def uri(object_type, name=None):
    return '{0}/~Common~{1}'.format(PATHS[object_type], name or CASES[object_type][0])


def args_for(object_type, **extra):
    name, dummy, options = CASES[object_type]
    result = dict(type=object_type, name=name)
    result.update(copy.deepcopy(options))
    result.update(extra)
    return result


def scalar_variant(entry, kind, value):
    """Returns a valid value for an option that is different from the value."""
    choices = entry.get('choices')
    if kind in ('strs', 'refs', 'urls'):
        if choices:
            unused = [c for c in choices if c not in value]
            return value + unused[:1] if unused else value[:-1]
        return value + ['extra']
    if choices:
        return [c for c in choices if c != value][0]
    if kind == 'bool':
        return not value
    if kind == 'int':
        return value + 1
    return value + 'x'


def variants(object_type, option, value):
    """Yields values for the option that differ from the value."""
    entry = ArgumentSpec().argument_spec[option]
    kind = SETTINGS[option][1]
    if kind != 'dicts':
        yield scalar_variant(entry, kind, value)
        return
    spec = ITEMS[option][object_type]
    identity, identity_kind = spec[0][0], spec[0][2]
    for key, dummy, sub_kind in spec[1:]:
        if key in value[0]:
            changed = dict(value[0], **{key: scalar_variant(entry['options'][key], sub_kind, value[0][key])})
            yield [changed] + value[1:]
    new_id = value[0][identity] + 100 if identity_kind == 'int' else value[0][identity] + '_extra'
    yield value + [dict(value[0], **{identity: new_id})]
    yield value[:-1]


class TestHelpers(unittest.TestCase):
    def test_settings_for(self):
        idp = settings_for('idp_connector')
        sp = settings_for('sp_service')

        self.assertIn('sso_uri', idp)
        self.assertNotIn('sp_host', idp)
        self.assertIn('sp_host', sp)
        self.assertNotIn('sso_uri', sp)
        self.assertIn('description', idp)
        self.assertNotIn('description', settings_for('attribute_consuming_service'))

    def test_every_option_has_an_item_description_when_it_is_a_list_of_dictionaries(self):
        for option, (dummy, kind, types) in SETTINGS.items():
            if kind == 'dicts':
                self.assertEqual(sorted(ITEMS[option]), sorted(types), option)

    def test_every_type_is_in_the_argument_spec_and_has_an_endpoint(self):
        spec = ArgumentSpec().argument_spec

        self.assertEqual(spec['type']['choices'], TYPES)
        self.assertEqual(sorted(CASES), sorted(TYPES))
        self.assertTrue(set(SETTINGS) <= set(spec))
        for path in PATHS.values():
            self.assertTrue(path.startswith('/mgmt/tm/apm/'))

    def test_to_names(self):
        values = [
            'plain',
            {'name': 'with_path', 'fullPath': '/Common/with_path'},
            {'name': 'with_partition', 'partition': 'Foo'},
            {'name': 'bare'},
        ]

        self.assertEqual(to_names(values), ['plain', '/Common/with_path', '/Foo/with_partition', 'bare'])

    def test_normalize_value(self):
        self.assertEqual(normalize_value('bool', True, 'Common'), 'true')
        self.assertEqual(normalize_value('bool', 'false', 'Common'), 'false')
        self.assertEqual(normalize_value('int', '443', 'Common'), 443)
        self.assertEqual(normalize_value('ref', 'a.crt', 'Foo'), '/Foo/a.crt')
        self.assertEqual(normalize_value('ref', '/Bar/a.crt', 'Foo'), '/Bar/a.crt')
        self.assertEqual(normalize_value('ref', '', 'Foo'), '')
        self.assertEqual(normalize_value('refs', ['b', dict(name='a', partition='Bar')], 'Foo'), ['/Bar/a', '/Foo/b'])
        self.assertEqual(normalize_value('strs', ['b', 'a'], 'Foo'), ['a', 'b'])
        self.assertEqual(normalize_value('urls', ['b', 'a'], 'Foo'), ['a', 'b'])
        self.assertEqual(normalize_value('str', 'x', 'Foo'), 'x')

    def test_read_item_from_the_task_and_from_the_device(self):
        spec = ITEMS['idp_connectors']['sp_service']

        from_task = read_item(spec, dict(name='idp', idp_matching_source=None, idp_matching_value='/*a'), 'Foo', False)
        from_api = read_item(
            spec, dict(name='idp', partition='Bar', idpMatchingSource=LANDING, other='ignored'), 'Foo', True
        )

        self.assertEqual(from_task, dict(name='/Foo/idp', idp_matching_value='/*a'))
        self.assertEqual(from_api, dict(name='/Bar/idp', idp_matching_source=LANDING))

    def test_read_item_falls_back_to_name_for_tmname(self):
        spec = ITEMS['attributes']['idp_service']

        self.assertEqual(read_item(spec, dict(tmName='one'), 'Common', True), dict(name='one'))
        self.assertEqual(read_item(spec, dict(name='two'), 'Common', True), dict(name='two'))

    def test_read_item_keeps_a_qualified_reference_of_an_item_without_a_partition(self):
        spec = ITEMS['idp_connectors']['sp_service']

        self.assertEqual(read_item(spec, dict(name='/Foo/idp'), 'Common', True), dict(name='/Foo/idp'))
        self.assertEqual(read_item(spec, dict(name='idp'), 'Common', True), dict(name='/Common/idp'))

    def test_check_options_rejects_options_of_another_type(self):
        for option, value, object_type in [
            ('sso_uri', 'https://idp', 'sp_service'),
            ('sp_host', 'host', 'idp_connector'),
            ('want_assertion_signed', False, 'idp_connector'),
            ('metadata_dest', '/tmp/file.xml', 'idp_connector'),
            ('metadata_source', '/tmp/file.xml', 'sp_service'),
            ('force', True, 'sp_service'),
            ('sign_metadata', True, 'idp_connector'),
            ('update_password', 'always', 'sp_service'),
            ('basic_auth_password', 'secret', 'sp_service'),
            ('classes', [dict(name='x')], 'sp_service'),
        ]:
            with self.assertRaises(F5ModuleError) as err:
                check_options({option: value}, object_type)
            self.assertIn("'{0}' cannot be used with type '{1}'".format(option, object_type), err.exception.args[0])

    def test_check_options_rejects_keys_of_the_entries_of_another_type(self):
        with self.assertRaises(F5ModuleError) as err:
            check_options(dict(attributes=[dict(name='a', multi_values=['x'])]), 'attribute_consuming_service')
        self.assertIn("'multi_values' of 'attributes' cannot be used with type", err.exception.args[0])

        with self.assertRaises(F5ModuleError) as err:
            check_options(dict(attributes=[dict(name='a', friendly_name='x')]), 'idp_service')
        self.assertIn("'friendly_name' of 'attributes'", err.exception.args[0])

    def test_check_options_accepts_defaults_and_shared_options(self):
        for object_type in ('idp_connector', 'sp_service', 'sp_automation'):
            check_options(
                dict(force=False, sign_metadata=False, update_password='on_create', description='foo', frequency=None),
                object_type
            ) if object_type != 'sp_service' else check_options(
                dict(force=False, sign_metadata=False, update_password='on_create', description='foo'), object_type
            )
        check_options(dict(metadata_cert='cert', attributes=[dict(name='a', attribute_name=None, multi_values=['x'])]), 'idp_service')
        check_options(dict(attributes=[dict(name='a', attribute_name='x', multi_values=None)]), 'attribute_consuming_service')

    def test_normalize_module_settings(self):
        result = normalize_module_settings(
            dict(name='my_idp', sso_uri='https://idp/sso', idp_certificate='idp.crt', want_authn_request_signed=True,
                 sp_host='ignored', description=None, artifact_resolution_service_port=0, basic_auth_password='secret'),
            'idp_connector', 'Foo'
        )

        self.assertEqual(result, dict(
            sso_uri='https://idp/sso', idp_certificate='/Foo/idp.crt', want_authn_request_signed='true',
            artifact_resolution_service_port=0,
        ))

    def test_normalize_module_settings_keeps_empty_values(self):
        self.assertEqual(
            normalize_module_settings(dict(sp_certificate='', idp_connectors=[], auth_context_methods=[]), 'sp_service', 'Common'),
            dict(sp_certificate='', idp_connectors=[], auth_context_methods=[])
        )

    def test_normalize_module_settings_lists_of_dictionaries(self):
        result = normalize_module_settings(
            dict(idp_connectors=[dict(name='one', idp_matching_source=None, idp_matching_value='/*a')]), 'sp_service', 'Foo'
        )

        self.assertEqual(result, dict(idp_connectors=[dict(name='/Foo/one', idp_matching_value='/*a')]))

    def test_normalize_api_settings_reads_subcollections_and_references(self):
        attributes = normalize_api_settings(
            load_fixture('load_saml_attribute_consuming_service.json'), 'attribute_consuming_service', 'Common'
        )
        urls = normalize_api_settings(load_fixture('load_saml_sp_automation.json'), 'sp_automation', 'Common')
        idp_urls = normalize_api_settings(load_fixture('load_saml_idp_automation.json'), 'idp_automation', 'Common')
        empty = normalize_api_settings(dict(metadataUrlsReference=dict(link='x')), 'sp_automation', 'Common')

        self.assertEqual([item['name'] for item in attributes['attributes']], ['mail', 'department'])
        self.assertEqual(urls['metadata_urls'], [
            'https://other.example.com/metadata.xml', 'https://partner.example.com/metadata.xml'
        ])
        self.assertEqual(idp_urls['metadata_urls'][0], 'https://idp.example.com/metadata.xml')
        self.assertEqual(empty, dict(metadata_urls=[]))

    def test_normalize_api_settings_sp_service(self):
        result = normalize_api_settings(load_fixture('load_saml_sp_service.json'), 'sp_service', 'Common')

        self.assertEqual(result['idp_connectors'][1], dict(
            name='/Common/partner_idp', idp_matching_source=LANDING, idp_matching_value='/*partner'
        ))
        self.assertEqual(result['sp_signkey'], '/Common/sp.key')
        self.assertEqual(result['want_assertion_encrypted'], 'true')
        self.assertEqual(result['attribute_consuming_services'], [
            dict(name='/Common/my_attributes', attribute_consuming_service_index=3)
        ])
        self.assertNotIn('sso_uri', result)

    def test_normalize_api_settings_adds_the_partition_to_unqualified_names(self):
        result = normalize_api_settings(dict(spCertificate='sp.crt', spSignkey=''), 'sp_service', 'Foo')

        self.assertEqual(result, dict(sp_certificate='/Foo/sp.crt', sp_signkey=''))

    def test_normalize_api_settings_leaves_out_missing_values_and_secrets(self):
        result = normalize_api_settings(
            dict(basicAuthPassword='$M$xyz', entityId='https://idp'), 'idp_connector', 'Common'
        )

        self.assertEqual(result, dict(entity_id='https://idp'))

    def test_diff_settings_no_change(self):
        want = normalize_module_settings(args_for('sp_service'), 'sp_service', 'Common')
        have = normalize_api_settings(load_fixture('load_saml_sp_service.json'), 'sp_service', 'Common')

        self.assertEqual(diff_settings('sp_service', want, have), {})

    def test_diff_settings_lists_ignore_order(self):
        want = normalize_module_settings(dict(auth_context_methods=['b', 'a']), 'sp_service', 'Common')
        have = normalize_api_settings(dict(authContextMethods=['a', 'b']), 'sp_service', 'Common')

        self.assertEqual(diff_settings('sp_service', want, have), {})

    def test_diff_settings_lists_of_dictionaries(self):
        want = dict(idp_connectors=[dict(name='/Common/a', idp_matching_value='/*a')])
        same = dict(idp_connectors=[dict(name='/Common/a', idp_matching_source=LANDING, idp_matching_value='/*a')])

        self.assertEqual(diff_settings('sp_service', want, same), {})
        self.assertEqual(diff_settings('sp_service', want, dict(idp_connectors=[])), want)
        self.assertEqual(diff_settings('sp_service', want, {}), want)
        self.assertEqual(diff_settings('sp_service', want, dict(idp_connectors=[dict(name='/Common/b')])), want)
        self.assertEqual(diff_settings('sp_service', want, dict(idp_connectors=[dict(name='/Common/a')])), want)
        self.assertEqual(
            diff_settings('sp_service', want, dict(idp_connectors=same['idp_connectors'] + [dict(name='/Common/b')])), want
        )
        self.assertEqual(diff_settings('sp_service', dict(idp_connectors=[]), same), dict(idp_connectors=[]))

    def test_diff_settings_empty_values_on_an_object_without_them_are_no_change(self):
        self.assertEqual(
            diff_settings('sp_service', dict(description='', sp_certificate='', idp_connectors=[], auth_context_methods=[]), {}), {}
        )

    def test_diff_settings_scalars(self):
        self.assertEqual(diff_settings('sp_service', dict(sp_host='a'), dict(sp_host='b')), dict(sp_host='a'))
        self.assertEqual(diff_settings('sp_service', dict(description=''), dict(description='b')), dict(description=''))
        self.assertEqual(
            diff_settings('idp_service', dict(assertion_validity=1), dict(assertion_validity=2)), dict(assertion_validity=1)
        )
        self.assertEqual(diff_settings('idp_service', dict(assertion_validity=0), {}), dict(assertion_validity=0))

    def test_build_payload(self):
        self.assertEqual(
            build_payload('sp_service', dict(
                sp_host='portal.example.com', want_assertion_signed='true',
                idp_connectors=[dict(name='/Common/a', idp_matching_value='/*a')],
            )),
            dict(
                spHost='portal.example.com', wantAssertionSigned='true',
                idpConnectors=[dict(name='/Common/a', idpMatchingValue='/*a')],
            )
        )

    def test_build_payload_names_the_urls_of_an_sp_automation_and_not_those_of_an_idp_automation(self):
        urls = ['https://a.example.com/m.xml', 'https://b.example.com/m.xml']

        self.assertEqual(build_payload('sp_automation', dict(metadata_urls=urls)), dict(metadataUrls=[
            dict(name='url1', urlValue=urls[0]), dict(name='url2', urlValue=urls[1])
        ]))
        self.assertEqual(build_payload('idp_automation', dict(metadata_urls=urls)), dict(metadataUrls=urls))

    def test_build_payload_uses_tmname_for_the_attributes_of_an_idp_service(self):
        settings = dict(attributes=[dict(name='mail', name_format='uri', multi_values=['a'], encrypt='false')])

        self.assertEqual(build_payload('idp_service', settings), dict(attributes=[
            dict(tmName='mail', nameFormat='uri', multiValues=['a'], encrypt='false')
        ]))
        self.assertEqual(build_payload('attribute_consuming_service', dict(attributes=[dict(name='mail')])), dict(
            attributes=[dict(name='mail')]
        ))

    def test_report_settings(self):
        self.assertEqual(
            report_settings(dict(want_authn_request_signed='true', force_authn='false', sp_host='a', frequency=3)),
            dict(want_authn_request_signed=True, force_authn=False, sp_host='a', frequency=3)
        )

    def test_normalize_metadata(self):
        unsigned = b'<md:EntityDescriptor xmlns:md="urn" ID="I1" entityID="sp"><md:x/></md:EntityDescriptor>'
        signed = unsigned.replace(b'<md:x/>', b'<ds:Signature xmlns:ds="x"><a/>\n</ds:Signature><md:x/>')

        self.assertEqual(normalize_metadata(unsigned), b'<md:EntityDescriptor xmlns:md="urn" entityID="sp"><md:x/></md:EntityDescriptor>')
        self.assertIn(b'<Signature/>', normalize_metadata(signed))
        self.assertNotIn(b'ds:Signature', normalize_metadata(signed))

    def test_module_parameters(self):
        set_module_args(dict(
            type='idp_connector', name='my_idp', metadata_cert='meta.crt', basic_auth_password='secret',
            basic_auth_username='user'
        ))
        module = AnsibleModule(
            argument_spec=ArgumentSpec().argument_spec, supports_check_mode=True
        )
        params = ModuleParameters(params=module.params)

        self.assertEqual(params.metadata_cert, '/Common/meta.crt')
        self.assertIsNone(params.metadata_signkey)
        self.assertEqual(params.settings, dict(basic_auth_username='user'))
        self.assertEqual(params.secrets, dict(basicAuthPassword='secret'))

    def test_module_parameters_without_secrets(self):
        set_module_args(dict(type='sp_service', name='my_sp', metadata_signkey='sp.key'))
        module = AnsibleModule(
            argument_spec=ArgumentSpec().argument_spec, supports_check_mode=True
        )
        params = ModuleParameters(params=module.params)

        self.assertEqual(params.secrets, {})
        self.assertIsNone(params.metadata_cert)
        self.assertEqual(params.metadata_signkey, '/Common/sp.key')

    def test_argument_spec(self):
        spec = ArgumentSpec()

        self.assertTrue(spec.supports_check_mode)
        self.assertTrue(spec.argument_spec['basic_auth_password']['no_log'])
        self.assertEqual(spec.argument_spec['partition']['default'], 'Common')
        self.assertEqual(spec.argument_spec['update_password']['default'], 'on_create')


class TestManager(unittest.TestCase):
    def setUp(self):
        self.spec = ArgumentSpec()
        self.work_dir = tempfile.mkdtemp()
        self.p1 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_saml_config.send_teem')
        self.m1 = self.p1.start()
        self.m1.return_value = True
        self.p2 = patch('ansible_collections.f5networks.f5_bigip.plugins.modules.bigip_saml_config.F5Client')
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
        shutil.rmtree(self.work_dir)

    def _file(self, name, content=b'<EntityDescriptor/>'):
        path = os.path.join(self.work_dir, name)
        with open(path, 'wb') as f:
            f.write(content)
        return path

    def _manager(self, args):
        self.m2.return_value = MagicMock()
        set_module_args(args)
        module = AnsibleModule(
            argument_spec=self.spec.argument_spec,
            supports_check_mode=self.spec.supports_check_mode
        )
        return ModuleManager(module=module)

    def _existing(self, args, fixture=None):
        mm = self._manager(args)
        fixture = fixture or CASES[args['type']][1]
        mm.client.get.return_value = dict(code=200, contents=load_fixture(fixture))
        mm.client.patch.return_value = dict(code=200, contents={})
        mm.client.post.return_value = dict(code=200, contents={})
        mm.client.delete.return_value = dict(code=200, contents={})
        return mm

    def _missing(self, args):
        mm = self._manager(args)
        mm.client.get.return_value = dict(code=404, contents='not found')
        mm.client.post.return_value = dict(code=200, contents={})
        mm.client.patch.return_value = dict(code=200, contents={})
        return mm

    def _export_content(self, mm, content=b'<EntityDescriptor entityID="sp"/>'):
        """Makes the download of the exported metadata write the given content."""
        def download(url, dest):
            with open(dest, 'wb') as f:
                f.write(content)
        mm.client.plugin.download_file = Mock(side_effect=download)

    # Every kind of object

    def test_existing_object_that_matches_is_not_changed(self, *args):
        for object_type in TYPES:
            with self.subTest(object_type):
                mm = self._existing(args_for(object_type))

                results = mm.exec_module()

                self.assertFalse(results['changed'])
                self.assertFalse(mm.client.patch.called)
                self.assertFalse(mm.client.post.called)
                self.assertEqual(mm.client.get.call_args[0][0], uri(object_type) + '?expandSubcollections=true')

    def test_existing_object_without_options_is_not_changed(self, *args):
        for object_type in TYPES:
            with self.subTest(object_type):
                mm = self._existing(dict(type=object_type, name=CASES[object_type][0]))

                self.assertFalse(mm.exec_module()['changed'])
                self.assertFalse(mm.client.patch.called)

    def test_existing_object_that_has_nothing_set_is_changed_by_every_option(self, *args):
        for object_type in TYPES:
            for option, value in args_for(object_type).items():
                if option not in SETTINGS:
                    continue
                with self.subTest('{0} {1}'.format(object_type, option)):
                    mm = self._existing(
                        {'type': object_type, 'name': CASES[object_type][0], option: value},
                        CASES[object_type][1]
                    )
                    mm.client.get.return_value = dict(code=200, contents=dict(name=CASES[object_type][0]))
                    kind = SETTINGS[option][1]
                    empty = (kind in ('str', 'ref') and value == '') or (kind in ('refs', 'strs', 'urls', 'dicts') and not value)

                    results = mm.exec_module()

                    self.assertEqual(results['changed'], not empty)

    def test_every_option_that_is_different_is_changed_on_its_own(self, *args):
        for object_type in TYPES:
            for option, value in args_for(object_type).items():
                if option not in SETTINGS:
                    continue
                for variant in variants(object_type, option, value):
                    with self.subTest('{0} {1} {2}'.format(object_type, option, variant)):
                        mm = self._existing(args_for(object_type, **{option: variant}))

                        results = mm.exec_module()

                        self.assertTrue(results['changed'])
                        self.assertIn(option, results)
                        self.assertEqual(mm.client.patch.call_count, 1)
                        self.assertEqual(mm.client.patch.call_args[0][0], uri(object_type))
                        self.assertEqual(list(mm.client.patch.call_args[1]['data']), [SETTINGS[option][0]])

    def test_create(self, *args):
        for object_type in TYPES:
            with self.subTest(object_type):
                options = args_for(object_type)
                mm = self._missing(options)

                results = mm.exec_module()

                self.assertTrue(results['changed'])
                self.assertEqual(mm.client.post.call_count, 1)
                self.assertEqual(mm.client.post.call_args[0][0], PATHS[object_type])
                data = mm.client.post.call_args[1]['data']
                expected = set(['name', 'partition'] + [SETTINGS[option][0] for option in options if option in SETTINGS])
                self.assertEqual(set(data), expected)
                self.assertEqual(data['name'], CASES[object_type][0])
                self.assertEqual(data['partition'], 'Common')
                for option in options:
                    if option in SETTINGS:
                        self.assertIn(option, results)
                self.assertFalse(mm.client.patch.called)

    def test_create_in_a_partition(self, *args):
        mm = self._missing(args_for('sp_service', partition='Foo', idp_connectors=[dict(name='idp')], sp_certificate='sp.crt'))

        mm.exec_module()

        data = mm.client.post.call_args[1]['data']
        self.assertEqual(data['partition'], 'Foo')
        self.assertEqual(data['idpConnectors'], [dict(name='/Foo/idp')])
        self.assertEqual(data['spCertificate'], '/Foo/sp.crt')

    def test_create_check_mode(self, *args):
        for object_type in TYPES:
            with self.subTest(object_type):
                mm = self._missing(args_for(object_type, _ansible_check_mode=True))

                self.assertTrue(mm.exec_module()['changed'])
                self.assertFalse(mm.client.post.called)

    def test_update_check_mode(self, *args):
        options = args_for('sp_service', sp_host='new.example.com', _ansible_check_mode=True)
        mm = self._existing(options)

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['sp_host'], 'new.example.com')
        self.assertFalse(mm.client.patch.called)

    def test_request_is_sent_again_while_the_device_is_busy(self, *args):
        busy = dict(code=503, contents={'message': 'There is an active asynchronous task executing.'})
        mm = self._existing(args_for('sp_service'))
        mm.client.get.side_effect = [busy, busy, dict(code=200, contents=load_fixture('load_saml_sp_service.json'))]

        with patch.object(bigip_saml_config.time, 'sleep') as sleep:
            results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertEqual(mm.client.get.call_count, 3)
        self.assertEqual(sleep.call_args_list, [call(BUSY_DELAY), call(BUSY_DELAY)])

    def test_request_gives_up_when_the_device_stays_busy(self, *args):
        busy = dict(code=503, contents={'message': 'There is an active asynchronous task executing.'})
        mm = self._manager(dict(type='sp_service', name='my_sp'))
        mm.client.get.return_value = busy

        with patch.object(bigip_saml_config.time, 'sleep') as sleep:
            with self.assertRaises(F5ModuleError) as err:
                mm.exec_module()

        self.assertIn('active asynchronous task', str(err.exception))
        self.assertEqual(mm.client.get.call_count, BUSY_RETRIES)
        self.assertEqual(sleep.call_count, BUSY_RETRIES - 1)

    def test_other_server_errors_are_not_sent_again(self, *args):
        mm = self._manager(dict(type='sp_service', name='my_sp'))
        mm.client.get.return_value = dict(code=503, contents='service unavailable')

        with patch.object(bigip_saml_config.time, 'sleep') as sleep:
            with self.assertRaises(F5ModuleError):
                mm.exec_module()

        self.assertEqual(mm.client.get.call_count, 1)
        self.assertFalse(sleep.called)

    def test_create_failure(self, *args):
        mm = self._missing(args_for('sp_service'))
        mm.client.post.return_value = dict(code=400, contents='invalid configuration')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid configuration', err.exception.args[0])

    def test_update_failure(self, *args):
        mm = self._existing(args_for('sp_service', sp_host='new.example.com'))
        mm.client.patch.return_value = dict(code=400, contents='invalid configuration')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid configuration', err.exception.args[0])

    def test_exists_unexpected_response(self, *args):
        mm = self._manager(dict(type='idp_connector', name='my_idp'))
        mm.client.get.return_value = dict(code=503, contents='internal server error')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('internal server error', err.exception.args[0])

    def test_options_of_another_type_are_rejected(self, *args):
        mm = self._existing(dict(type='sp_service', name='my_sp', sso_uri='https://idp'), 'load_saml_sp_service.json')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn("'sso_uri' cannot be used with type 'sp_service'", err.exception.args[0])
        self.assertFalse(mm.client.get.called)

    # Lists

    def test_update_removes_all_connectors_of_an_sp_service(self, *args):
        mm = self._existing(dict(type='sp_service', name='my_sp', idp_connectors=[]))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['idp_connectors'], [])
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(idpConnectors=[]))

    def test_update_with_no_connectors_on_an_sp_service_without_them_is_idempotent(self, *args):
        mm = self._existing(dict(type='sp_service', name='plain_sp', idp_connectors=[]), 'load_saml_sp_service_minimal.json')

        self.assertFalse(mm.exec_module()['changed'])

    def test_update_sp_service_with_selection_criteria(self, *args):
        mm = self._existing(dict(
            type='sp_service', name='my_sp', idp_connectors=[
                dict(name='my_idp', idp_matching_source=LANDING, idp_matching_value='/*corporate'),
                dict(name='partner_idp', idp_matching_source=LANDING, idp_matching_value='/*other'),
            ]
        ))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(idpConnectors=[
            dict(name='/Common/my_idp', idpMatchingSource=LANDING, idpMatchingValue='/*corporate'),
            dict(name='/Common/partner_idp', idpMatchingSource=LANDING, idpMatchingValue='/*other'),
        ]))

    def test_update_sp_service_with_connectors_that_have_no_criteria_is_idempotent_for_the_names(self, *args):
        mm = self._existing(
            dict(type='sp_service', name='my_sp', idp_connectors=[dict(name='partner_idp'), dict(name='my_idp')])
        )

        self.assertFalse(mm.exec_module()['changed'])

    def test_update_idp_service_attributes(self, *args):
        mm = self._existing(dict(type='idp_service', name='my_idp_service', attributes=[
            dict(name='department', name_format='basic', multi_values=['%{session.ad.last.attr.department}']),
        ]))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(attributes=[
            dict(tmName='department', nameFormat='basic', multiValues=['%{session.ad.last.attr.department}'])
        ]))

    def test_update_idp_service_attributes_read_with_name(self, *args):
        fixture = load_fixture('load_saml_idp_service.json')
        for attribute in fixture['attributes']:
            attribute['name'] = attribute.pop('tmName')
        mm = self._existing(dict(type='idp_service', name='my_idp_service', attributes=[
            dict(name='mail', name_format='uri'), dict(name='department', name_format='basic')
        ]))
        mm.client.get.return_value = dict(code=200, contents=fixture)

        self.assertFalse(mm.exec_module()['changed'])

    def test_update_attribute_consuming_service_payload(self, *args):
        mm = self._existing(dict(type='attribute_consuming_service', name='my_attributes', attributes=[
            dict(name='mail', attribute_name='urn:oid:0.9.2342.19200300.100.1.3', is_required=False),
        ]))

        mm.exec_module()

        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(attributes=[
            dict(name='mail', attributeName='urn:oid:0.9.2342.19200300.100.1.3', isRequired='false')
        ]))

    def test_update_sp_automation_payload(self, *args):
        mm = self._existing(dict(
            type='sp_automation', name='my_sp_automation', metadata_urls=['https://new.example.com/metadata.xml']
        ))

        mm.exec_module()

        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(
            metadataUrls=[dict(name='url1', urlValue='https://new.example.com/metadata.xml')]
        ))

    def test_update_idp_automation_payload(self, *args):
        mm = self._existing(dict(
            type='idp_automation', name='my_idp_automation', metadata_urls=['https://new.example.com/metadata.xml']
        ))

        mm.exec_module()

        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(metadataUrls=['https://new.example.com/metadata.xml']))

    def test_update_idempotent_with_partial_entries(self, *args):
        mm = self._existing(dict(type='attribute_consuming_service', name='my_attributes', attributes=[
            dict(name='mail'), dict(name='department'),
        ]))

        self.assertFalse(mm.exec_module()['changed'])

    # Secrets

    def test_create_sends_the_password(self, *args):
        for object_type in ('idp_connector', 'artifact_resolution_service'):
            with self.subTest(object_type):
                mm = self._missing(args_for(object_type, basic_auth_password='secret'))

                results = mm.exec_module()

                self.assertEqual(mm.client.post.call_args[1]['data']['basicAuthPassword'], 'secret')
                self.assertNotIn('basic_auth_password', results)

    def test_update_does_not_send_the_password_by_default(self, *args):
        mm = self._existing(args_for('idp_connector', basic_auth_password='secret'))

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.patch.called)

    def test_update_does_not_send_the_password_with_other_changes_by_default(self, *args):
        mm = self._existing(args_for('idp_connector', basic_auth_password='secret', sso_uri='https://idp.example.com/new'))

        mm.exec_module()

        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(ssoUri='https://idp.example.com/new'))

    def test_update_sends_the_password_when_it_is_always_updated(self, *args):
        mm = self._existing(args_for('artifact_resolution_service', basic_auth_password='secret', update_password='always'))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertNotIn('basic_auth_password', results)
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(basicAuthPassword='secret'))

    def test_update_always_with_a_password_in_check_mode(self, *args):
        mm = self._existing(args_for('idp_connector', basic_auth_password='secret', update_password='always', _ansible_check_mode=True))

        self.assertTrue(mm.exec_module()['changed'])
        self.assertFalse(mm.client.patch.called)

    def test_update_always_without_a_password_is_no_change(self, *args):
        mm = self._existing(args_for('idp_connector', update_password='always'))

        self.assertFalse(mm.exec_module()['changed'])

    def test_create_from_metadata_sends_the_password_after_the_import(self, *args):
        mm = self._missing(dict(
            type='idp_connector', name='my_idp', metadata_source=self._file('idp.xml'), basic_auth_password='secret'
        ))

        mm.exec_module()

        self.assertNotIn('basicAuthPassword', mm.client.post.call_args_list[0][1]['data'])
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(basicAuthPassword='secret'))

    # Metadata import

    def test_create_from_metadata(self, *args):
        for object_type, path in (('idp_connector', 'my_idp'), ('sp_connector', 'my_connector')):
            with self.subTest(object_type):
                source = self._file('metadata.xml')
                mm = self._missing(dict(type=object_type, name=path, metadata_source=source, metadata_cert='meta.crt'))

                results = mm.exec_module()

                import_file = '{0}_{1}_import.xml'.format(path, object_type)
                self.assertTrue(results['changed'])
                self.assertIs(results['metadata_imported'], True)
                mm.client.plugin.upload_file.assert_called_once_with(
                    '/mgmt/shared/file-transfer/uploads', source, import_file
                )
                calls = mm.client.post.call_args_list
                self.assertEqual(calls[0][0][0], PATHS[object_type])
                self.assertEqual(calls[0][1]['data'], dict(
                    name=path, partition='Common', importMetadata='/var/config/rest/downloads/' + import_file,
                    metadataCert='/Common/meta.crt',
                ))
                self.assertEqual(calls[1][0][0], '/mgmt/tm/util/unix-rm/')
                self.assertEqual(
                    calls[1][1]['data'], dict(command='run', utilCmdArgs='/var/config/rest/downloads/' + import_file)
                )
                self.assertFalse(mm.client.patch.called)

    def test_create_from_metadata_without_a_certificate(self, *args):
        mm = self._missing(dict(type='idp_connector', name='my_idp', metadata_source=self._file('idp_metadata.xml')))

        mm.exec_module()

        self.assertNotIn('metadataCert', mm.client.post.call_args_list[0][1]['data'])

    def test_create_from_metadata_with_a_missing_file(self, *args):
        mm = self._missing(dict(type='idp_connector', name='my_idp', metadata_source=os.path.join(self.work_dir, 'nope.xml')))

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('does not exist', err.exception.args[0])
        self.assertFalse(mm.client.post.called)

    def test_create_from_metadata_failed_upload(self, *args):
        mm = self._missing(dict(type='idp_connector', name='my_idp', metadata_source=self._file('idp_metadata.xml')))
        mm.client.plugin.upload_file.side_effect = F5ModuleError('upload broke')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('Failed to upload the metadata file', err.exception.args[0])
        self.assertFalse(mm.client.post.called)

    def test_create_from_metadata_failure_still_removes_the_uploaded_file(self, *args):
        mm = self._missing(dict(type='sp_connector', name='my_connector', metadata_source=self._file('sp_metadata.xml')))
        mm.client.post.side_effect = [dict(code=400, contents='invalid metadata'), dict(code=200, contents={})]

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid metadata', err.exception.args[0])
        self.assertEqual(mm.client.post.call_args[0][0], '/mgmt/tm/util/unix-rm/')

    def test_create_from_metadata_check_mode(self, *args):
        mm = self._missing(dict(
            type='idp_connector', name='my_idp', metadata_source=self._file('idp_metadata.xml'), _ansible_check_mode=True
        ))

        self.assertTrue(mm.exec_module()['changed'])
        self.assertFalse(mm.client.post.called)
        self.assertFalse(mm.client.plugin.upload_file.called)

    def test_create_from_metadata_applies_the_settings_after_the_import(self, *args):
        mm = self._missing(dict(
            type='sp_connector', name='my_connector', description='integration test SP', want_assertion_signed=True,
            assertion_consumer_services=[dict(index=0, uri='https://sp/acs')], metadata_source=self._file('sp.xml'),
        ))

        results = mm.exec_module()

        self.assertEqual(results['description'], 'integration test SP')
        calls = mm.client.post.call_args_list
        self.assertEqual(calls[0][1]['data'], dict(
            name='my_connector', partition='Common',
            importMetadata='/var/config/rest/downloads/my_connector_sp_connector_import.xml'
        ))
        self.assertEqual(calls[1][0][0], '/mgmt/tm/util/unix-rm/')
        self.assertEqual(mm.client.patch.call_count, 1)
        self.assertEqual(mm.client.patch.call_args[0][0], uri('sp_connector', 'my_connector'))
        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(
            description='integration test SP', wantAssertionSigned='true',
            assertionConsumerServices=[dict(index=0, uri='https://sp/acs')],
        ))

    def test_create_from_metadata_failure_to_apply_the_settings(self, *args):
        mm = self._missing(dict(
            type='idp_connector', name='my_idp', description='foo', metadata_source=self._file('idp_metadata.xml')
        ))
        mm.client.patch.return_value = dict(code=400, contents='invalid description')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid description', err.exception.args[0])

    def test_update_does_not_import_the_metadata_again(self, *args):
        mm = self._existing(dict(type='idp_connector', name='my_idp', metadata_source=self._file('idp_metadata.xml')))

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.plugin.upload_file.called)
        self.assertFalse(mm.client.patch.called)

    def test_update_imports_the_metadata_again_when_forced(self, *args):
        mm = self._existing(dict(type='idp_connector', name='my_idp', metadata_source=self._file('idp_metadata.xml'), force=True))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertIs(results['metadata_imported'], True)
        self.assertEqual(mm.client.patch.call_args[0][0], uri('idp_connector'))
        self.assertEqual(
            mm.client.patch.call_args[1]['data'],
            dict(importMetadata='/var/config/rest/downloads/my_idp_idp_connector_import.xml')
        )
        self.assertEqual(mm.client.post.call_args[0][0], '/mgmt/tm/util/unix-rm/')

    def test_update_forced_import_with_changes(self, *args):
        mm = self._existing(dict(
            type='idp_connector', name='my_idp', sso_uri='https://idp.example.com/new', force=True,
            metadata_source=self._file('idp_metadata.xml')
        ))

        mm.exec_module()

        self.assertEqual(
            [call[1]['data'] for call in mm.client.patch.call_args_list],
            [
                dict(importMetadata='/var/config/rest/downloads/my_idp_idp_connector_import.xml'),
                dict(ssoUri='https://idp.example.com/new'),
            ],
        )

    def test_update_forced_import_check_mode(self, *args):
        mm = self._existing(dict(
            type='idp_connector', name='my_idp', metadata_source=self._file('idp_metadata.xml'), force=True,
            _ansible_check_mode=True
        ))

        self.assertTrue(mm.exec_module()['changed'])
        self.assertFalse(mm.client.patch.called)

    def test_update_import_failure_still_removes_the_uploaded_file(self, *args):
        mm = self._existing(dict(type='idp_connector', name='my_idp', metadata_source=self._file('idp.xml'), force=True))
        mm.client.patch.return_value = dict(code=400, contents='invalid metadata')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('invalid metadata', err.exception.args[0])
        self.assertEqual(mm.client.post.call_args[0][0], '/mgmt/tm/util/unix-rm/')

    def test_remove_file_failure(self, *args):
        mm = self._missing(dict(type='idp_connector', name='my_idp', metadata_source=self._file('idp.xml')))
        mm.client.post.side_effect = [dict(code=200, contents={}), dict(code=500, contents='cannot remove')]

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('cannot remove', err.exception.args[0])

    # Metadata export

    def test_export_metadata(self, *args):
        for object_type in ('sp_service', 'idp_service'):
            with self.subTest(object_type):
                name = CASES[object_type][0]
                dest = os.path.join(self.work_dir, object_type + '.xml')
                mm = self._existing(dict(type=object_type, name=name, metadata_dest=dest))
                self._export_content(mm)

                results = mm.exec_module()

                work = '/shared/tmp/{0}_{1}_metadata.xml'.format(name, object_type)
                images = '/shared/images/{0}_{1}_metadata.xml'.format(name, object_type)
                self.assertTrue(results['changed'])
                self.assertEqual(results['metadata_dest'], dest)
                with open(dest, 'rb') as f:
                    self.assertEqual(f.read(), b'<EntityDescriptor entityID="sp"/>')
                self.assertEqual(mm.client.patch.call_count, 1)
                self.assertEqual(mm.client.patch.call_args[0][0], uri(object_type))
                self.assertEqual(mm.client.patch.call_args[1]['data'], dict(metadataFile=work, exportMetadata='no-signing'))
                calls = mm.client.post.call_args_list
                self.assertEqual(calls[0][0][0], '/mgmt/tm/util/unix-mv/')
                self.assertEqual(calls[0][1]['data'], dict(command='run', utilCmdArgs='{0} {1}'.format(work, images)))
                self.assertEqual(calls[1][0][0], '/mgmt/tm/util/unix-rm/')
                self.assertEqual(calls[1][1]['data'], dict(command='run', utilCmdArgs=images))
                self.assertEqual(
                    mm.client.plugin.download_file.call_args[0][0],
                    '/mgmt/cm/autodeploy/software-image-downloads/{0}_{1}_metadata.xml'.format(name, object_type)
                )

    def test_export_metadata_when_the_object_is_created(self, *args):
        dest = os.path.join(self.work_dir, 'sp_metadata.xml')
        mm = self._missing(dict(type='sp_service', name='my_sp', entity_id='https://sp', metadata_dest=dest))
        self._export_content(mm)

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertEqual(results['metadata_dest'], dest)
        self.assertEqual(mm.client.patch.call_args[1]['data']['exportMetadata'], 'no-signing')

    def test_export_metadata_unchanged_file_is_no_change(self, *args):
        dest = self._file('sp_metadata.xml', b'<EntityDescriptor entityID="sp"/>')
        mm = self._existing(dict(type='sp_service', name='my_sp', metadata_dest=dest))
        self._export_content(mm)

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertNotIn('metadata_dest', results)

    def test_export_metadata_ignores_the_random_id_of_every_export(self, *args):
        old = b'<?xml version="1.0"?>\n<EntityDescriptor xmlns="urn" ID="Iaaaa" entityID="sp">\n<x/></EntityDescriptor>'
        new = b'<?xml version="1.0"?>\n<EntityDescriptor xmlns="urn" ID="Ibbbb" entityID="sp">\n<x/></EntityDescriptor>'
        dest = self._file('sp_metadata.xml', old)
        mm = self._existing(dict(type='sp_service', name='my_sp', metadata_dest=dest))
        self._export_content(mm, new)

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        with open(dest, 'rb') as f:
            self.assertEqual(f.read(), old)

    def test_export_metadata_writes_when_more_than_the_id_changed(self, *args):
        old = b'<EntityDescriptor ID="Iaaaa" entityID="sp"><x/></EntityDescriptor>'
        new = b'<EntityDescriptor ID="Ibbbb" entityID="other"><x/></EntityDescriptor>'
        dest = self._file('sp_metadata.xml', old)
        mm = self._existing(dict(type='sp_service', name='my_sp', metadata_dest=dest))
        self._export_content(mm, new)

        self.assertTrue(mm.exec_module()['changed'])
        with open(dest, 'rb') as f:
            self.assertEqual(f.read(), new)

    def test_export_metadata_ignores_the_signature_of_every_export(self, *args):
        signed = (
            b'<md:EntityDescriptor xmlns:md="urn" ID="I%s" entityID="sp"><ds:Signature xmlns:ds="x">'
            b'<ds:SignatureValue>%s</ds:SignatureValue>\n</ds:Signature><md:x/></md:EntityDescriptor>'
        )
        dest = self._file('sp_metadata.xml', signed % (b'1', b'AAAA'))
        mm = self._existing(dict(type='sp_service', name='my_sp', metadata_dest=dest))
        self._export_content(mm, signed % (b'2', b'BBBB'))

        self.assertFalse(mm.exec_module()['changed'])

    def test_export_metadata_signed_and_unsigned_metadata_are_different(self, *args):
        unsigned = b'<EntityDescriptor ID="I1" entityID="sp"><x/></EntityDescriptor>'
        signed = b'<EntityDescriptor ID="I2" entityID="sp"><ds:Signature>sig</ds:Signature><x/></EntityDescriptor>'
        dest = self._file('sp_metadata.xml', unsigned)
        mm = self._existing(dict(type='sp_service', name='my_sp', metadata_dest=dest))
        self._export_content(mm, signed)

        self.assertTrue(mm.exec_module()['changed'])

    def test_export_signed_metadata(self, *args):
        dest = os.path.join(self.work_dir, 'sp_metadata.xml')
        mm = self._existing(dict(
            type='idp_service', name='my_idp_service', metadata_dest=dest, sign_metadata=True, metadata_cert='idp.crt',
            metadata_signkey='idp.key',
        ))
        self._export_content(mm)

        mm.exec_module()

        self.assertEqual(mm.client.patch.call_args[1]['data'], dict(
            metadataFile='/shared/tmp/my_idp_service_idp_service_metadata.xml', exportMetadata='with-signing',
            metadataCert='/Common/idp.crt', metadataSignkey='/Common/idp.key',
        ))

    def test_export_signed_metadata_requires_a_certificate_and_key(self, *args):
        dest = os.path.join(self.work_dir, 'sp_metadata.xml')
        mm = self._existing(dict(type='sp_service', name='my_sp', metadata_dest=dest, sign_metadata=True, metadata_cert='sp.crt'))

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn("requires 'metadata_cert' and 'metadata_signkey'", err.exception.args[0])
        self.assertFalse(mm.client.patch.called)

    def test_export_metadata_alongside_changes(self, *args):
        dest = os.path.join(self.work_dir, 'sp_metadata.xml')
        mm = self._existing(dict(type='sp_service', name='my_sp', metadata_dest=dest, sp_host='new.example.com'))
        self._export_content(mm)

        results = mm.exec_module()

        self.assertEqual(results['sp_host'], 'new.example.com')
        self.assertEqual(
            [call[1]['data'] for call in mm.client.patch.call_args_list],
            [
                dict(spHost='new.example.com'),
                dict(metadataFile='/shared/tmp/my_sp_sp_service_metadata.xml', exportMetadata='no-signing'),
            ],
        )

    def test_export_metadata_unchanged_file_with_changes_is_still_a_change(self, *args):
        dest = self._file('sp_metadata.xml', b'<EntityDescriptor entityID="sp"/>')
        mm = self._existing(dict(type='sp_service', name='my_sp', metadata_dest=dest, sp_host='new.example.com'))
        self._export_content(mm)

        self.assertTrue(mm.exec_module()['changed'])

    def test_export_metadata_check_mode(self, *args):
        dest = os.path.join(self.work_dir, 'sp_metadata.xml')
        mm = self._existing(dict(type='sp_service', name='my_sp', metadata_dest=dest, _ansible_check_mode=True))

        self.assertTrue(mm.exec_module()['changed'])
        self.assertFalse(mm.client.patch.called)

    def test_export_metadata_check_mode_with_an_existing_file(self, *args):
        dest = self._file('sp_metadata.xml')
        mm = self._existing(dict(type='sp_service', name='my_sp', metadata_dest=dest, _ansible_check_mode=True))

        self.assertFalse(mm.exec_module()['changed'])

    def test_export_metadata_failure(self, *args):
        mm = self._existing(dict(type='sp_service', name='my_sp', metadata_dest=os.path.join(self.work_dir, 'sp.xml')))
        mm.client.patch.return_value = dict(code=400, contents='cannot export')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('cannot export', err.exception.args[0])

    def test_export_metadata_move_failure(self, *args):
        mm = self._existing(dict(type='sp_service', name='my_sp', metadata_dest=os.path.join(self.work_dir, 'sp.xml')))
        mm.client.post.return_value = dict(code=400, contents='cannot move')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('cannot move', err.exception.args[0])

    def test_export_metadata_file_not_found_on_the_device(self, *args):
        mm = self._existing(dict(type='sp_service', name='my_sp', metadata_dest=os.path.join(self.work_dir, 'sp.xml')))
        mm.client.post.return_value = dict(code=200, contents=dict(commandResult='mv: cannot stat file'))

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('cannot stat', err.exception.args[0])

    def test_export_metadata_cleans_up_when_the_download_fails(self, *args):
        mm = self._existing(dict(type='sp_service', name='my_sp', metadata_dest=os.path.join(self.work_dir, 'sp.xml')))
        mm.client.plugin.download_file = Mock(side_effect=F5ModuleError('download failed'))

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('download failed', err.exception.args[0])
        self.assertEqual(mm.client.post.call_args[1]['data']['utilCmdArgs'], '/shared/images/my_sp_sp_service_metadata.xml')

    # Remove

    def test_remove(self, *args):
        for object_type in TYPES:
            with self.subTest(object_type):
                mm = self._manager(dict(type=object_type, name=CASES[object_type][0], state='absent'))
                mm.client.get.side_effect = [
                    dict(code=200, contents=load_fixture(CASES[object_type][1])),
                    dict(code=404, contents='not found'),
                ]
                mm.client.delete.return_value = dict(code=200, contents={})

                results = mm.exec_module()

                self.assertTrue(results['changed'])
                self.assertEqual(mm.client.delete.call_args[0][0], uri(object_type))

    def test_remove_idempotent(self, *args):
        mm = self._manager(dict(type='sp_service', name='my_sp', state='absent'))
        mm.client.get.return_value = dict(code=404, contents='not found')

        results = mm.exec_module()

        self.assertFalse(results['changed'])
        self.assertFalse(mm.client.delete.called)

    def test_remove_check_mode(self, *args):
        mm = self._existing(dict(type='sp_service', name='my_sp', state='absent', _ansible_check_mode=True))

        results = mm.exec_module()

        self.assertTrue(results['changed'])
        self.assertFalse(mm.client.delete.called)

    def test_remove_failure(self, *args):
        mm = self._existing(dict(type='idp_connector', name='my_idp', state='absent'))
        mm.client.delete.return_value = dict(code=400, contents='connector is in use')

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('in use', err.exception.args[0])

    def test_remove_still_exists(self, *args):
        mm = self._existing(dict(type='idp_connector', name='my_idp', state='absent'))

        with self.assertRaises(F5ModuleError) as err:
            mm.exec_module()

        self.assertIn('Failed to delete', err.exception.args[0])

    def test_announce_deprecations(self, *args):
        mm = self._manager(dict(type='idp_connector', name='my_idp'))
        result = {'__warnings': [dict(msg='old option', version='9.9.9')]}

        mm._announce_deprecations(result)

        mm.client.module.deprecate.assert_called_once_with(msg='old option', version='9.9.9')
        self.assertNotIn('__warnings', result)

    def test_main_success(self, *args):
        set_module_args(dict(type='idp_connector', name='my_idp'))

        with patch.object(bigip_saml_config, 'Connection'), \
                patch.object(bigip_saml_config.ModuleManager, 'exec_module') as exec_module:
            exec_module.return_value = dict(changed=True)
            with self.assertRaises(AnsibleExitJson) as result:
                bigip_saml_config.main()

        self.assertTrue(result.exception.args[0]['changed'])

    def test_main_failure(self, *args):
        set_module_args(dict(type='idp_connector', name='my_idp'))

        with patch.object(bigip_saml_config, 'Connection'), \
                patch.object(bigip_saml_config.ModuleManager, 'exec_module') as exec_module:
            exec_module.side_effect = F5ModuleError('boom')
            with self.assertRaises(AnsibleFailJson) as result:
                bigip_saml_config.main()

        self.assertEqual(result.exception.args[0]['msg'], 'boom')
