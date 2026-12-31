#!/usr/bin/python
# -*- coding: utf-8 -*-
#
# Copyright: (c) 2026, F5 Networks Inc.
# GNU General Public License v3.0 (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function
__metaclass__ = type

DOCUMENTATION = r'''
---
module: bigip_saml_config
short_description: Manage APM SAML objects on a BIG-IP
description:
  - Manage the SAML objects of APM on a BIG-IP, that is IdP connectors, SP services, SP connectors, IdP services (SAML
    SSO configurations), SAML resources, artifact resolution services, attribute consuming services, authentication
    context class lists and the IdP and SP automation objects.
  - An IdP connector describes an external identity provider that the BIG-IP uses as a SAML service provider. The
    metadata file of the IdP can be imported when the connector is created.
  - An SP service describes the BIG-IP as a SAML service provider. Its metadata can be exported to a local file to
    configure the IdP.
  - An SP connector describes an external service provider that the BIG-IP serves as a SAML identity provider. The
    metadata file of the SP can be imported.
  - An IdP service describes the BIG-IP as a SAML identity provider. Its metadata can be exported to a local file to
    configure the SP.
version_added: 3.16.0
options:
  type:
    description:
      - Specifies which kind of SAML object is managed.
      - C(idp_connector) is an external SAML identity provider, C(/mgmt/tm/apm/aaa/saml-idp-connector) on the device.
      - C(sp_service) is a SAML service provider on the BIG-IP, C(/mgmt/tm/apm/aaa/saml) on the device.
      - C(sp_connector) is an external SAML service provider, C(/mgmt/tm/apm/sso/saml-sp-connector) on the device.
      - C(idp_service) is a SAML identity provider on the BIG-IP, C(/mgmt/tm/apm/sso/saml) on the device.
      - C(saml_resource) is a SAML resource, C(/mgmt/tm/apm/sso/saml-resource) on the device.
      - C(artifact_resolution_service) is a service that resolves SAML artifacts,
        C(/mgmt/tm/apm/saml/artifact-resolution-service) on the device.
      - C(attribute_consuming_service) is a list of attributes that an SP requests,
        C(/mgmt/tm/apm/saml/attribute-consuming-service) on the device.
      - C(auth_context_class_list) is a list of authentication context classes,
        C(/mgmt/tm/apm/saml/auth-context-class-list) on the device.
      - C(sp_automation) creates SP connectors from published metadata, C(/mgmt/tm/apm/sso/saml-sp-automation) on the
        device.
      - C(idp_automation) creates IdP connectors from published metadata, C(/mgmt/tm/apm/aaa/saml-idp-automation) on
        the device.
    type: str
    required: True
    choices:
      - idp_connector
      - sp_service
      - sp_connector
      - idp_service
      - saml_resource
      - artifact_resolution_service
      - attribute_consuming_service
      - auth_context_class_list
      - sp_automation
      - idp_automation
  name:
    description:
      - Specifies the name of the object.
    type: str
    required: True
  description:
    description:
      - Description of the object.
      - To remove the description, set this option to an empty string.
      - Not used when I(type=attribute_consuming_service), use I(service_description).
    type: str
  location_specific:
    description:
      - Whether the object is specific to the location where it is used, so that it is not synchronized between
        devices as a shared object.
      - Used when I(type) is C(idp_connector), C(sp_service), C(sp_connector), C(idp_service), C(saml_resource) or
        C(artifact_resolution_service).
    type: bool
  entity_id:
    description:
      - Unique identifier of the IdP or SP, usually a URI.
      - When creating an IdP connector or SP connector from a metadata file, the entity ID is taken from the file.
      - Used when I(type) is C(idp_connector), C(sp_service), C(sp_connector) or C(idp_service).
    type: str
  sso_binding:
    description:
      - Method that the IdP uses to receive authentication requests from the BIG-IP.
      - Used when I(type=idp_connector).
    type: str
    choices:
      - http-post
      - http-redirect
  sso_uri:
    description:
      - URI of the single sign-on service of the IdP.
      - Used when I(type=idp_connector).
    type: str
  idp_certificate:
    description:
      - Certificate of the IdP. An IdP connector uses it to verify the signature of assertions, an IdP service uses it
        to sign them.
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type) is C(idp_connector) or C(idp_service).
    type: str
  secondary_idp_certificate:
    description:
      - Second certificate of the IdP that is accepted for signatures, for example while the certificate is replaced.
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type=idp_connector).
    type: str
  identity_location:
    description:
      - Where the user identity is in the SAML assertion, either an attribute or the subject.
      - Used when I(type=idp_connector).
    type: str
    choices:
      - attribute
      - subject
  identity_location_attribute:
    description:
      - Name of the attribute that holds the user identity, when I(identity_location=attribute).
      - Used when I(type=idp_connector).
    type: str
  want_authn_request_signed:
    description:
      - Whether the IdP requires authentication requests to be signed.
      - Used when I(type=idp_connector).
    type: bool
  want_detached_signature:
    description:
      - Whether the IdP requires a detached signature on authentication requests that use the redirect binding.
      - Used when I(type=idp_connector).
    type: bool
  signature_type:
    description:
      - Algorithm that signs the authentication requests that the BIG-IP sends.
      - Used when I(type) is C(idp_connector) or C(sp_connector).
    type: str
    choices:
      - rsa-sha1
      - rsa-sha256
      - rsa-sha384
      - rsa-sha512
  name_qualifier:
    description:
      - Name qualifier of the subject, used when the name ID of the user is created or checked.
      - Used when I(type) is C(idp_connector) or C(idp_service).
    type: str
  single_logout_uri:
    description:
      - URI of the single logout service.
      - Used when I(type) is C(idp_connector) or C(sp_connector).
    type: str
  single_logout_response_uri:
    description:
      - URI that single logout responses are sent to.
      - Used when I(type) is C(idp_connector) or C(sp_connector).
    type: str
  artifact_resolution_service_addr:
    description:
      - IP address of the artifact resolution service of the IdP.
      - Used when I(type=idp_connector).
    type: str
  artifact_resolution_service_port:
    description:
      - Port of the artifact resolution service.
      - Used when I(type) is C(idp_connector) or C(artifact_resolution_service).
    type: int
  artifact_resolution_service_url:
    description:
      - URL of the artifact resolution service of the IdP.
      - The port in the URL, or 443 when it has none, must be the same as I(artifact_resolution_service_port).
      - Used when I(type=idp_connector).
    type: str
  sign_artifact_resolution_rq:
    description:
      - Whether the artifact resolution requests to the IdP are signed.
      - Used when I(type=idp_connector).
    type: bool
  serverssl_profile_name:
    description:
      - Server SSL profile for the connections to the artifact resolution service of the IdP, or to the servers that
        publish the metadata.
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type) is C(idp_connector) or C(sp_automation).
    type: str
  basic_auth_username:
    description:
      - User name for basic authentication to the artifact resolution service.
      - Used when I(type) is C(idp_connector) or C(artifact_resolution_service).
    type: str
  basic_auth_password:
    description:
      - Password for basic authentication to the artifact resolution service.
      - The device does not return the password, so it cannot be compared. See I(update_password).
      - Used when I(type) is C(idp_connector) or C(artifact_resolution_service).
    type: str
  update_password:
    description:
      - When C(always), I(basic_auth_password) is set on an existing object, which is always reported as a change.
      - When C(on_create), I(basic_auth_password) is only set when the object is created.
      - Used when I(type) is C(idp_connector) or C(artifact_resolution_service).
    type: str
    choices:
      - always
      - on_create
    default: on_create
  metadata_source:
    description:
      - Path on the Ansible controller of the metadata file of the IdP or SP, used to create the connector.
      - The file is uploaded to the device and imported when the connector is created. The entity ID, the URIs and the
        certificates are taken from it.
      - An existing connector is only imported again when I(force=true).
      - Used when I(type) is C(idp_connector) or C(sp_connector).
    type: path
  force:
    description:
      - When C(true) and I(metadata_source) is specified, the metadata file is imported again into an existing
        connector, which is always reported as a change.
      - Used when I(type) is C(idp_connector) or C(sp_connector).
    type: bool
    default: false
  metadata_cert:
    description:
      - Certificate on the device.
      - With I(type=idp_connector) or I(type=sp_connector) it is used to verify the signature of the imported metadata
        file. The device only accepts it when the metadata file does not contain the certificate itself, otherwise the
        import fails because the certificate is given twice.
      - With I(type=sp_service) or I(type=idp_service) it is the certificate that signs exported metadata.
      - Names without a partition are placed in the partition set by C(partition).
    type: str
  assertion_consumer_binding:
    description:
      - Binding that the IdP uses to send the assertion to the BIG-IP.
      - Used when I(type=sp_service).
    type: str
    choices:
      - http-post
      - http-artifact
  want_assertion_signed:
    description:
      - Whether assertions must be signed.
      - Used when I(type) is C(sp_service) or C(sp_connector).
    type: bool
  want_assertion_encrypted:
    description:
      - Whether assertions must be encrypted.
      - Used when I(type) is C(sp_service) or C(sp_connector).
    type: bool
  is_authn_request_signed:
    description:
      - Whether the authentication requests of the SP are signed.
      - Used when I(type) is C(sp_service) or C(sp_connector).
    type: bool
  sp_certificate:
    description:
      - Certificate of the SP that is included in the SP metadata, so that the IdP can verify signed requests and
        encrypt assertions.
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type) is C(sp_service) or C(sp_connector).
    type: str
  sp_signkey:
    description:
      - Private key that signs authentication requests.
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type=sp_service).
    type: str
  sp_decryption_cert:
    description:
      - Certificate whose public key the IdP uses to encrypt assertions.
      - Required by the device when I(want_assertion_encrypted=true).
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type=sp_service).
    type: str
  sp_decryption_key:
    description:
      - Private key that decrypts assertions, it belongs to I(sp_decryption_cert).
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type=sp_service).
    type: str
  sp_host:
    description:
      - Host name of the BIG-IP as an SP, required when I(entity_id) is not a valid URL.
      - Used when I(type=sp_service).
    type: str
  sp_scheme:
    description:
      - Scheme of the SP URLs.
      - Used when I(type=sp_service).
    type: str
    choices:
      - http
      - https
  relay_state:
    description:
      - Where users are redirected after they are authenticated, unless the IdP sends a relay state.
      - Used when I(type) is C(sp_service) or C(sp_connector).
    type: str
  provider_name:
    description:
      - Name of the provider that is sent in authentication requests.
      - Used when I(type=sp_service).
    type: str
  name_id_policy_format:
    description:
      - Name ID format that is requested from the IdP.
      - Used when I(type=sp_service).
    type: str
  name_id_policy_allow_create:
    description:
      - Whether the IdP may create a new identifier for the user.
      - Used when I(type=sp_service).
    type: bool
  name_id_policy_sp_name_qualifier:
    description:
      - SP name qualifier that is sent in the name ID policy.
      - Used when I(type=sp_service).
    type: str
  force_authn:
    description:
      - Whether the IdP must authenticate the user again even if the user has a session.
      - Used when I(type=sp_service).
    type: bool
  idp_connectors:
    description:
      - IdP connectors that the SP service sends users to for authentication.
      - The list replaces the connectors configured on the device, the order is not significant.
      - To remove all connectors, specify an empty list.
      - The device requires I(idp_matching_source) and I(idp_matching_value) on each connector when the SP service has
        more than one connector.
      - Used when I(type=sp_service).
    type: list
    elements: dict
    suboptions:
      name:
        description:
          - Name of the IdP connector, names without a partition are placed in the partition set by C(partition).
        type: str
        required: true
      idp_matching_source:
        description:
          - Session variable or value that is matched to select this connector, for example
            C(%{session.server.landinguri}).
        type: str
      idp_matching_value:
        description:
          - Value that I(idp_matching_source) is matched with, for example C(/*corporate).
        type: str
  auth_context_class_list:
    description:
      - Authentication context class list that the SP service requests.
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type=sp_service).
    type: str
  auth_context_comparison_method:
    description:
      - How the IdP compares the requested authentication context classes with the ones it supports.
      - Used when I(type=sp_service).
    type: str
    choices:
      - better
      - exact
      - maximum
      - minimum
  auth_context_methods:
    description:
      - Authentication context classes that the SP service requests, in addition to I(auth_context_class_list).
      - When I(auth_context_class_list) is set, each class must be in that list.
      - The order is not significant.
      - Used when I(type=sp_service).
    type: list
    elements: str
  attribute_consuming_services:
    description:
      - Attribute consuming services that the SP service offers, the order is not significant.
      - To remove all of them, specify an empty list.
      - Used when I(type=sp_service).
    type: list
    elements: dict
    suboptions:
      name:
        description:
          - Name of the attribute consuming service, names without a partition are placed in the partition set by
            C(partition).
        type: str
        required: true
      attribute_consuming_service_index:
        description:
          - Index of the attribute consuming service in the SP metadata.
        type: int
  default_attribute_consuming_service:
    description:
      - Attribute consuming service that is the default one in the SP metadata.
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type=sp_service).
    type: str
  assertion_consumer_services:
    description:
      - Endpoints of the SP that receive assertions, the order is not significant.
      - Used when I(type=sp_connector).
    type: list
    elements: dict
    suboptions:
      index:
        description:
          - Index of the endpoint.
        type: int
        required: true
      binding:
        description:
          - Binding of the endpoint.
        type: str
        choices:
          - http-artifact
          - http-post
          - paos
      is_default:
        description:
          - Whether this endpoint is the default one.
        type: bool
      uri:
        description:
          - URI of the endpoint.
        type: str
  encryption_type:
    description:
      - Algorithm that encrypts assertions for the SP.
      - Used when I(type=sp_connector).
    type: str
    choices:
      - aes128
      - aes192
      - aes256
  multi_domain_location:
    description:
      - Scheme, host name and optionally the port of the virtual server on this BIG-IP that the SP is behind, for example
        C(https://application.example.com).
      - Required by the device when I(sp_location=internal-multi-domain).
      - Used when I(type=sp_connector).
    type: str
  sp_encryption_certificate:
    description:
      - Certificate of the SP that encrypts assertions for it.
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type=sp_connector).
    type: str
  sp_location:
    description:
      - Where the SP is.
      - Used when I(type=sp_connector).
    type: str
    choices:
      - external
      - internal
      - internal-multi-domain
  sp_name_qualifier:
    description:
      - Name qualifier of the SP.
      - Used when I(type=sp_connector).
    type: str
  want_response_signed:
    description:
      - Whether the SAML response must be signed.
      - Used when I(type=sp_connector).
    type: bool
  apm_log_config:
    description:
      - Log settings of the IdP service.
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type=idp_service).
    type: str
  artifact_resolution_service_name:
    description:
      - Artifact resolution service that the IdP service uses.
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type=idp_service).
    type: str
  assertion_validity:
    description:
      - Number of seconds that an assertion is valid.
      - Used when I(type=idp_service).
    type: int
  auth_context_method:
    description:
      - Authentication context class that is put in the assertion.
      - Used when I(type=idp_service).
    type: str
  encrypt_subject:
    description:
      - Whether the subject of the assertion is encrypted.
      - Used when I(type=idp_service).
    type: bool
  encryption_type_subject:
    description:
      - Algorithm that encrypts the subject.
      - Used when I(type=idp_service).
    type: str
    choices:
      - aes128
      - aes192
      - aes256
  idp_certificate_session_var:
    description:
      - Session variable that holds the certificate that signs assertions, instead of I(idp_certificate).
      - Must be in session variable format, for example C(%{session.custom.cert}).
      - Used when I(type=idp_service).
    type: str
  idp_host:
    description:
      - Host name of the BIG-IP as an IdP.
      - Used when I(type=idp_service).
    type: str
  idp_scheme:
    description:
      - Scheme of the IdP URLs.
      - Used when I(type=idp_service).
    type: str
    choices:
      - http
      - https
  idp_signkey:
    description:
      - Private key that signs assertions.
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type=idp_service).
    type: str
  idp_signkey_session_var:
    description:
      - Session variable that holds the key that signs assertions, instead of I(idp_signkey).
      - Must be in session variable format, for example C(%{session.custom.key}).
      - Used when I(type=idp_service).
    type: str
  key_transport_algorithm:
    description:
      - Algorithm that encrypts the keys of encrypted assertions.
      - Used when I(type=idp_service).
    type: str
    choices:
      - rsa-oaep
      - rsa-v1.5
  log_level:
    description:
      - Level of the log messages of the IdP service.
      - Used when I(type=idp_service).
    type: str
    choices:
      - alert
      - crit
      - debug
      - emerg
      - err
      - info
      - notice
      - warn
  saml_profiles:
    description:
      - SAML profiles that the IdP service supports, the order is not significant.
      - Used when I(type=idp_service).
    type: list
    elements: str
    choices:
      - ecp
      - web-browser-sso
  sp_connectors:
    description:
      - SP connectors that the IdP service serves, the order is not significant.
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type=idp_service).
    type: list
    elements: str
  subject_type:
    description:
      - Format of the subject of the assertion.
      - Used when I(type=idp_service).
    type: str
    choices:
      - email-address
      - kerberos
      - transient
      - win-domain-qualified-name
      - entity
      - persistent
      - unspecified
      - x509-subject
  subject_value:
    description:
      - Value of the subject of the assertion, usually a session variable.
      - Used when I(type=idp_service).
    type: str
  attributes:
    description:
      - Attributes, the order is not significant.
      - With I(type=idp_service) they are the attributes that are put in the assertion.
      - With I(type=attribute_consuming_service) they are the attributes that the SP requests, the service needs at
        least one.
      - To remove all of them, specify an empty list.
      - Used when I(type) is C(idp_service) or C(attribute_consuming_service).
    type: list
    elements: dict
    suboptions:
      name:
        description:
          - Name of the attribute entry.
        type: str
        required: true
      attribute_name:
        description:
          - Name of the SAML attribute, for example C(urn:oid:1.3.6.1.4.1.5923.1.1.1.7).
          - Used when I(type=attribute_consuming_service).
        type: str
      friendly_name:
        description:
          - Friendly name of the SAML attribute.
          - Used when I(type=attribute_consuming_service).
        type: str
      is_required:
        description:
          - Whether the SP requires the attribute.
          - Used when I(type=attribute_consuming_service).
        type: bool
      name_format:
        description:
          - Format of the attribute name.
          - With I(type=idp_service) it is C(basic), C(unspecified) or C(uri).
          - With I(type=attribute_consuming_service) it is the URN of the format, for example
            C(urn:oasis:names:tc:SAML:2.0:attrname-format:uri).
        type: str
      multi_values:
        description:
          - Values of the attribute, usually session variables.
          - Used when I(type=idp_service).
        type: list
        elements: str
      encrypt:
        description:
          - Whether the attribute is encrypted.
          - Used when I(type=idp_service).
        type: bool
      encryption_type:
        description:
          - Algorithm that encrypts the attribute.
          - Used when I(type=idp_service).
        type: str
        choices:
          - aes128
          - aes192
          - aes256
  customization_group:
    description:
      - Customization group of the SAML resource.
      - The device does not check that the group exists.
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type=saml_resource).
    type: str
  sso_config_saml:
    description:
      - IdP service that the SAML resource or the SP automation uses.
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type) is C(saml_resource) or C(sp_automation).
    type: str
  publish_on_webtop:
    description:
      - Whether the SAML resource is shown on the full webtop.
      - Used when I(type=saml_resource).
    type: bool
  artifact_resolution_service_host:
    description:
      - Host name of the artifact resolution service.
      - Used when I(type=artifact_resolution_service).
    type: str
  artifact_send_method:
    description:
      - Method that is used to send artifact resolve requests.
      - Used when I(type=artifact_resolution_service).
    type: str
    choices:
      - http-post
      - http-redirect
  artifact_validity:
    description:
      - Number of seconds that an artifact is valid.
      - Used when I(type=artifact_resolution_service).
    type: int
  virtual_server_name:
    description:
      - Virtual server that receives the artifact resolve requests and sends the responses.
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type=artifact_resolution_service).
    type: str
  want_artifact_resolution_rq_signed:
    description:
      - Whether artifact resolve requests must be signed.
      - Used when I(type=artifact_resolution_service).
    type: bool
  service_name:
    description:
      - Name of the service that is shown in the SP metadata.
      - Used when I(type=attribute_consuming_service).
    type: str
  service_description:
    description:
      - Description of the service that is shown in the SP metadata.
      - Used when I(type=attribute_consuming_service).
    type: str
  classes:
    description:
      - Authentication context classes of the list, each with a unique order and value, the order of the list is not
        significant.
      - To remove all of them, specify an empty list.
      - Used when I(type=auth_context_class_list).
    type: list
    elements: dict
    suboptions:
      name:
        description:
          - Name of the class.
        type: str
        required: true
      order:
        description:
          - Relative level of security from 1 (least secure) to 255 (most secure).
        type: int
      value:
        description:
          - URN of the authentication context class, for example
            C(urn:oasis:names:tc:SAML:2.0:ac:classes:Password).
        type: str
  dns_resolver_name:
    description:
      - DNS resolver that is used to fetch the metadata files, it must exist on the device.
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type=sp_automation).
    type: str
  frequency:
    description:
      - Interval in minutes at which the metadata files are fetched.
      - Used when I(type) is C(sp_automation) or C(idp_automation).
    type: int
  metadata_urls:
    description:
      - URLs of the published metadata files, the order is not significant.
      - Used when I(type) is C(sp_automation) or C(idp_automation).
    type: list
    elements: str
  sp_obj_name_tag:
    description:
      - Tag that is put in the names of the SP connectors that are created.
      - Used when I(type=sp_automation).
    type: str
  aaa_saml_server:
    description:
      - SP service that the IdP connectors that are created are added to.
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type=idp_automation).
    type: str
  connection_properties:
    description:
      - Properties of the connections that fetch the metadata files, the order is not significant.
      - Used when I(type=idp_automation).
    type: list
    elements: dict
    suboptions:
      name:
        description:
          - Name of the entry.
        type: str
        required: true
      dns_resolver_name:
        description:
          - DNS resolver of the connection, it must exist on the device. Names without a partition are placed in the
            partition set by C(partition).
        type: str
      serverssl_profile_name:
        description:
          - Server SSL profile of the connection, names without a partition are placed in the partition set by
            C(partition).
        type: str
  idp_matching_source:
    description:
      - Session variable or value that selects the IdP connectors that are created.
      - Used when I(type=idp_automation).
    type: str
  idp_obj_name_tag:
    description:
      - Tag that is put in the names of the IdP connectors that are created.
      - Used when I(type=idp_automation).
    type: str
  metadata_matching_tag:
    description:
      - Tag in the metadata that is matched with I(idp_matching_source).
      - Used when I(type=idp_automation).
    type: str
  metadata_dest:
    description:
      - Path on the Ansible controller where the metadata of the SP service or IdP service is saved.
      - The metadata is exported on the device, downloaded and written to the file.
      - The device gives the metadata a new random ID and a new signature on every export. These are ignored when the
        exported metadata is compared with the file, so the file is only written and a change only reported when
        something else changed, or when the metadata is signed now and was not before, or the other way around.
      - Used when I(type) is C(sp_service) or C(idp_service).
    type: path
  sign_metadata:
    description:
      - Whether the exported metadata is signed, which requires I(metadata_cert) and I(metadata_signkey).
      - Used when I(type) is C(sp_service) or C(idp_service).
    type: bool
    default: false
  metadata_signkey:
    description:
      - Private key on the device that signs the exported metadata.
      - Names without a partition are placed in the partition set by C(partition).
      - Used when I(type) is C(sp_service) or C(idp_service).
    type: str
  partition:
    description:
      - Device partition to manage resources on.
    type: str
    default: Common
  state:
    description:
      - When C(present), ensures the object exists and matches the specified options.
      - When C(absent), ensures the object is removed.
      - An object that another object refers to cannot be removed.
    type: str
    choices:
      - present
      - absent
    default: present
notes:
  - Requires the APM module to be provisioned on the BIG-IP.
  - When the device refuses a request with a 503 because an asynchronous task is running, the module sends the request
    again, up to 10 times, 3 seconds apart.
author:
  - F5 Networks (@F5Networks)
'''

EXAMPLES = r'''
- name: Create an IdP connector from the metadata of the IdP
  bigip_saml_config:
    type: idp_connector
    name: corporate_idp
    metadata_source: /home/user/idp_metadata.xml

- name: Create an IdP connector without a metadata file
  bigip_saml_config:
    type: idp_connector
    name: corporate_idp
    entity_id: https://idp.example.com/saml
    sso_uri: https://idp.example.com/saml/sso
    sso_binding: http-post
    idp_certificate: idp_signing.crt
    identity_location: subject

- name: Create an IdP connector that resolves artifacts
  bigip_saml_config:
    type: idp_connector
    name: artifact_idp
    entity_id: https://idp.example.com/artifact
    sso_uri: https://idp.example.com/artifact/sso
    artifact_resolution_service_url: https://idp.example.com/artifact/resolve
    basic_auth_username: resolver
    basic_auth_password: "{{ resolver_password }}"
    serverssl_profile_name: serverssl

- name: Create an SP service that selects the IdP connector by the landing URI
  bigip_saml_config:
    type: sp_service
    name: portal_sp
    entity_id: https://portal.example.com/sp
    want_assertion_signed: true
    want_assertion_encrypted: true
    sp_certificate: portal_sp.crt
    sp_signkey: portal_sp.key
    sp_decryption_cert: portal_sp.crt
    sp_decryption_key: portal_sp.key
    idp_connectors:
      - name: corporate_idp
        idp_matching_source: "%{session.server.landinguri}"
        idp_matching_value: /*corporate
      - name: partner_idp
        idp_matching_source: "%{session.server.landinguri}"
        idp_matching_value: /*partner

- name: Export the metadata of the SP service to a file
  bigip_saml_config:
    type: sp_service
    name: portal_sp
    metadata_dest: /home/user/portal_sp_metadata.xml

- name: Export signed metadata of the SP service
  bigip_saml_config:
    type: sp_service
    name: portal_sp
    metadata_dest: /home/user/portal_sp_metadata.xml
    sign_metadata: true
    metadata_cert: portal_sp.crt
    metadata_signkey: portal_sp.key

- name: Create an SP connector for an external SP
  bigip_saml_config:
    type: sp_connector
    name: partner_sp
    entity_id: https://partner.example.com/sp
    want_assertion_signed: true
    assertion_consumer_services:
      - index: 0
        uri: https://partner.example.com/acs
        binding: http-post
        is_default: true

- name: Create an IdP service that serves the SP connector
  bigip_saml_config:
    type: idp_service
    name: corporate_idp_service
    entity_id: https://idp.example.com/idp
    idp_host: idp.example.com
    idp_certificate: idp_signing.crt
    idp_signkey: idp_signing.key
    subject_type: email-address
    subject_value: "%{session.logon.last.email}"
    saml_profiles:
      - web-browser-sso
    sp_connectors:
      - partner_sp
    attributes:
      - name: department
        name_format: basic
        multi_values:
          - "%{session.ad.last.attr.department}"

- name: Create a SAML resource for the webtop
  bigip_saml_config:
    type: saml_resource
    name: partner_resource
    sso_config_saml: corporate_idp_service
    publish_on_webtop: true

- name: Create an attribute consuming service
  bigip_saml_config:
    type: attribute_consuming_service
    name: portal_attributes
    service_name: Portal
    service_description: Attributes that the portal requests
    attributes:
      - name: mail
        attribute_name: urn:oid:0.9.2342.19200300.100.1.3
        friendly_name: mail
        is_required: true
        name_format: urn:oasis:names:tc:SAML:2.0:attrname-format:uri

- name: Create an authentication context class list
  bigip_saml_config:
    type: auth_context_class_list
    name: portal_classes
    classes:
      - name: password
        order: 1
        value: urn:oasis:names:tc:SAML:2.0:ac:classes:Password
      - name: kerberos
        order: 2
        value: urn:oasis:names:tc:SAML:2.0:ac:classes:Kerberos

- name: Create an artifact resolution service
  bigip_saml_config:
    type: artifact_resolution_service
    name: portal_artifacts
    virtual_server_name: portal_vs
    artifact_send_method: http-post
    artifact_validity: 120

- name: Create an SP automation that creates SP connectors from published metadata
  bigip_saml_config:
    type: sp_automation
    name: partner_sp_automation
    sso_config_saml: corporate_idp_service
    dns_resolver_name: my_resolver
    sp_obj_name_tag: auto
    metadata_urls:
      - https://partner.example.com/metadata.xml

- name: Remove an SP service
  bigip_saml_config:
    type: sp_service
    name: portal_sp
    state: absent
'''

RETURN = r'''
description:
  description: The description of the object.
  returned: changed
  type: str
  sample: Corporate IdP
location_specific:
  description: Whether the object is specific to the location where it is used.
  returned: changed
  type: bool
  sample: false
entity_id:
  description: The entity ID of the object.
  returned: changed
  type: str
  sample: https://portal.example.com/sp
sso_binding:
  description: The single sign-on binding of the IdP connector.
  returned: changed
  type: str
  sample: http-post
sso_uri:
  description: The single sign-on URI of the IdP connector.
  returned: changed
  type: str
  sample: https://idp.example.com/saml/sso
idp_certificate:
  description: The certificate of the IdP connector or IdP service.
  returned: changed
  type: str
  sample: /Common/idp_signing.crt
secondary_idp_certificate:
  description: The second certificate of the IdP connector.
  returned: changed
  type: str
  sample: /Common/idp_signing_new.crt
identity_location:
  description: Where the user identity is in the assertion.
  returned: changed
  type: str
  sample: subject
identity_location_attribute:
  description: The attribute that holds the user identity.
  returned: changed
  type: str
  sample: uid
want_authn_request_signed:
  description: Whether the IdP requires signed authentication requests.
  returned: changed
  type: bool
  sample: false
want_detached_signature:
  description: Whether the IdP requires a detached signature.
  returned: changed
  type: bool
  sample: false
signature_type:
  description: The signature algorithm of the IdP connector or SP connector.
  returned: changed
  type: str
  sample: rsa-sha256
name_qualifier:
  description: The name qualifier of the IdP connector or IdP service.
  returned: changed
  type: str
  sample: example
single_logout_uri:
  description: The single logout URI.
  returned: changed
  type: str
  sample: https://idp.example.com/saml/slo
single_logout_response_uri:
  description: The single logout response URI.
  returned: changed
  type: str
  sample: https://idp.example.com/saml/slo-response
artifact_resolution_service_addr:
  description: The address of the artifact resolution service of the IdP connector.
  returned: changed
  type: str
  sample: 192.0.2.10
artifact_resolution_service_port:
  description: The port of the artifact resolution service.
  returned: changed
  type: int
  sample: 443
artifact_resolution_service_url:
  description: The URL of the artifact resolution service of the IdP connector.
  returned: changed
  type: str
  sample: https://idp.example.com/artifact/resolve
sign_artifact_resolution_rq:
  description: Whether the artifact resolution requests are signed.
  returned: changed
  type: bool
  sample: false
serverssl_profile_name:
  description: The server SSL profile of the object.
  returned: changed
  type: str
  sample: /Common/serverssl
basic_auth_username:
  description: The basic authentication user name for the artifact resolution service.
  returned: changed
  type: str
  sample: resolver
assertion_consumer_binding:
  description: The assertion consumer binding of the SP service.
  returned: changed
  type: str
  sample: http-post
want_assertion_signed:
  description: Whether assertions must be signed.
  returned: changed
  type: bool
  sample: true
want_assertion_encrypted:
  description: Whether assertions must be encrypted.
  returned: changed
  type: bool
  sample: true
is_authn_request_signed:
  description: Whether the authentication requests are signed.
  returned: changed
  type: bool
  sample: false
sp_certificate:
  description: The certificate of the SP service or SP connector.
  returned: changed
  type: str
  sample: /Common/portal_sp.crt
sp_signkey:
  description: The signing key of the SP service.
  returned: changed
  type: str
  sample: /Common/portal_sp.key
sp_decryption_cert:
  description: The certificate that is used to encrypt assertions for the SP service.
  returned: changed
  type: str
  sample: /Common/portal_sp.crt
sp_decryption_key:
  description: The key that decrypts assertions for the SP service.
  returned: changed
  type: str
  sample: /Common/portal_sp.key
sp_host:
  description: The host name of the SP service.
  returned: changed
  type: str
  sample: portal.example.com
sp_scheme:
  description: The scheme of the SP service URLs.
  returned: changed
  type: str
  sample: https
relay_state:
  description: The relay state of the SP service or SP connector.
  returned: changed
  type: str
  sample: https://portal.example.com/
provider_name:
  description: The provider name of the SP service.
  returned: changed
  type: str
  sample: Portal
name_id_policy_format:
  description: The name ID format that the SP service requests.
  returned: changed
  type: str
  sample: urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress
name_id_policy_allow_create:
  description: Whether the IdP may create a new identifier for the user.
  returned: changed
  type: bool
  sample: true
name_id_policy_sp_name_qualifier:
  description: The SP name qualifier of the name ID policy.
  returned: changed
  type: str
  sample: portal
force_authn:
  description: Whether the IdP must authenticate the user again.
  returned: changed
  type: bool
  sample: false
idp_connectors:
  description: The IdP connectors of the SP service.
  returned: changed
  type: list
  sample: [{"name": "/Common/corporate_idp", "idp_matching_source": "%{session.server.landinguri}"}]
auth_context_class_list:
  description: The authentication context class list of the SP service.
  returned: changed
  type: str
  sample: /Common/portal_classes
auth_context_comparison_method:
  description: The comparison method for authentication context classes.
  returned: changed
  type: str
  sample: exact
auth_context_methods:
  description: The authentication context classes that the SP service requests.
  returned: changed
  type: list
  sample: ['urn:oasis:names:tc:SAML:2.0:ac:classes:Password']
attribute_consuming_services:
  description: The attribute consuming services of the SP service.
  returned: changed
  type: list
  sample: [{"name": "/Common/portal_attributes", "attribute_consuming_service_index": 1}]
default_attribute_consuming_service:
  description: The default attribute consuming service of the SP service.
  returned: changed
  type: str
  sample: /Common/portal_attributes
assertion_consumer_services:
  description: The assertion consumer endpoints of the SP connector.
  returned: changed
  type: list
  sample: [{"index": 0, "uri": "https://partner.example.com/acs", "binding": "http-post", "is_default": "true"}]
encryption_type:
  description: The algorithm that encrypts assertions for the SP connector.
  returned: changed
  type: str
  sample: aes256
multi_domain_location:
  description: The location of the virtual server that the SP connector is behind.
  returned: changed
  type: str
  sample: https://application.example.com
sp_encryption_certificate:
  description: The certificate that encrypts assertions for the SP connector.
  returned: changed
  type: str
  sample: /Common/partner.crt
sp_location:
  description: Where the SP of the SP connector is.
  returned: changed
  type: str
  sample: external
sp_name_qualifier:
  description: The name qualifier of the SP connector.
  returned: changed
  type: str
  sample: partner
want_response_signed:
  description: Whether the SAML response must be signed.
  returned: changed
  type: bool
  sample: true
apm_log_config:
  description: The log settings of the IdP service.
  returned: changed
  type: str
  sample: /Common/default-log-setting
artifact_resolution_service_name:
  description: The artifact resolution service of the IdP service.
  returned: changed
  type: str
  sample: /Common/portal_artifacts
assertion_validity:
  description: The number of seconds that an assertion is valid.
  returned: changed
  type: int
  sample: 600
auth_context_method:
  description: The authentication context class that is put in the assertion.
  returned: changed
  type: str
  sample: urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport
encrypt_subject:
  description: Whether the subject is encrypted.
  returned: changed
  type: bool
  sample: false
encryption_type_subject:
  description: The algorithm that encrypts the subject.
  returned: changed
  type: str
  sample: aes128
idp_certificate_session_var:
  description: The session variable of the signing certificate.
  returned: changed
  type: str
  sample: '%{session.custom.cert}'
idp_host:
  description: The host name of the IdP service.
  returned: changed
  type: str
  sample: idp.example.com
idp_scheme:
  description: The scheme of the IdP service URLs.
  returned: changed
  type: str
  sample: https
idp_signkey:
  description: The key that signs assertions.
  returned: changed
  type: str
  sample: /Common/idp_signing.key
idp_signkey_session_var:
  description: The session variable of the signing key.
  returned: changed
  type: str
  sample: '%{session.custom.key}'
key_transport_algorithm:
  description: The algorithm that encrypts the keys of encrypted assertions.
  returned: changed
  type: str
  sample: rsa-oaep
log_level:
  description: The log level of the IdP service.
  returned: changed
  type: str
  sample: notice
saml_profiles:
  description: The SAML profiles of the IdP service.
  returned: changed
  type: list
  sample: ['web-browser-sso']
sp_connectors:
  description: The SP connectors of the IdP service.
  returned: changed
  type: list
  sample: ['/Common/partner_sp']
subject_type:
  description: The format of the subject of the assertion.
  returned: changed
  type: str
  sample: email-address
subject_value:
  description: The value of the subject of the assertion.
  returned: changed
  type: str
  sample: '%{session.logon.last.email}'
attributes:
  description: The attributes of the IdP service or attribute consuming service.
  returned: changed
  type: list
  sample: [{"name": "mail", "attribute_name": "urn:oid:0.9.2342.19200300.100.1.3", "is_required": "true"}]
customization_group:
  description: The customization group of the SAML resource.
  returned: changed
  type: str
  sample: /Common/saml_group
sso_config_saml:
  description: The IdP service of the SAML resource or SP automation.
  returned: changed
  type: str
  sample: /Common/corporate_idp_service
publish_on_webtop:
  description: Whether the SAML resource is shown on the webtop.
  returned: changed
  type: bool
  sample: true
artifact_resolution_service_host:
  description: The host name of the artifact resolution service.
  returned: changed
  type: str
  sample: bigip.example.com
artifact_send_method:
  description: The method that sends artifact resolve requests.
  returned: changed
  type: str
  sample: http-post
artifact_validity:
  description: The number of seconds that an artifact is valid.
  returned: changed
  type: int
  sample: 120
virtual_server_name:
  description: The virtual server of the artifact resolution service.
  returned: changed
  type: str
  sample: /Common/portal_vs
want_artifact_resolution_rq_signed:
  description: Whether artifact resolve requests must be signed.
  returned: changed
  type: bool
  sample: true
service_name:
  description: The name of the attribute consuming service.
  returned: changed
  type: str
  sample: Portal
service_description:
  description: The description of the attribute consuming service.
  returned: changed
  type: str
  sample: Attributes that the portal requests
classes:
  description: The authentication context classes of the list.
  returned: changed
  type: list
  sample: [{"name": "password", "order": 1, "value": "urn:oasis:names:tc:SAML:2.0:ac:classes:Password"}]
dns_resolver_name:
  description: The DNS resolver of the SP automation.
  returned: changed
  type: str
  sample: my_resolver
frequency:
  description: The interval in minutes at which the metadata files are fetched.
  returned: changed
  type: int
  sample: 60
metadata_urls:
  description: The URLs of the published metadata files.
  returned: changed
  type: list
  sample: ['https://partner.example.com/metadata.xml']
sp_obj_name_tag:
  description: The tag in the names of the SP connectors that are created.
  returned: changed
  type: str
  sample: auto
aaa_saml_server:
  description: The SP service of the IdP automation.
  returned: changed
  type: str
  sample: /Common/portal_sp
connection_properties:
  description: The connection properties of the IdP automation.
  returned: changed
  type: list
  sample: [{"name": "default", "dns_resolver_name": "my_resolver"}]
idp_matching_source:
  description: The matching source of the IdP automation.
  returned: changed
  type: str
  sample: '%{session.server.landinguri}'
idp_obj_name_tag:
  description: The tag in the names of the IdP connectors that are created.
  returned: changed
  type: str
  sample: auto
metadata_matching_tag:
  description: The tag in the metadata that is matched.
  returned: changed
  type: str
  sample: entityID
metadata_imported:
  description: Whether a metadata file was imported into the connector.
  returned: when a metadata file was imported
  type: bool
  sample: true
metadata_dest:
  description: The local file that the exported metadata was written to.
  returned: when the file was written
  type: str
  sample: /home/user/portal_sp_metadata.xml
'''

import os
import re
import tempfile
import time
from datetime import datetime

from ansible.module_utils.basic import AnsibleModule, env_fallback
from ansible.module_utils.connection import Connection

from ..module_utils.client import F5Client, send_teem
from ..module_utils.common import (
    F5ModuleError, AnsibleF5Parameters, transform_name, fq_name
)


IDPC = 'idp_connector'
SPS = 'sp_service'
SPC = 'sp_connector'
IDPS = 'idp_service'
RES = 'saml_resource'
ARS = 'artifact_resolution_service'
ACS = 'attribute_consuming_service'
ACL = 'auth_context_class_list'
SPA = 'sp_automation'
IDPA = 'idp_automation'

PATHS = {
    IDPC: '/mgmt/tm/apm/aaa/saml-idp-connector',
    SPS: '/mgmt/tm/apm/aaa/saml',
    SPC: '/mgmt/tm/apm/sso/saml-sp-connector',
    IDPS: '/mgmt/tm/apm/sso/saml',
    RES: '/mgmt/tm/apm/sso/saml-resource',
    ARS: '/mgmt/tm/apm/saml/artifact-resolution-service',
    ACS: '/mgmt/tm/apm/saml/attribute-consuming-service',
    ACL: '/mgmt/tm/apm/saml/auth-context-class-list',
    SPA: '/mgmt/tm/apm/sso/saml-sp-automation',
    IDPA: '/mgmt/tm/apm/aaa/saml-idp-automation',
}

TYPES = list(PATHS)

# The device answers with a 503 while an asynchronous task runs, a request is sent again after BUSY_DELAY seconds.
BUSY_RETRIES = 10
BUSY_DELAY = 3

IMPORT_TYPES = (IDPC, SPC)
EXPORT_TYPES = (SPS, IDPS)

# Option of the task -> (attribute of the API, kind of value, kinds of objects it applies to). The kinds of value are
#   str, int and bool (the device uses the strings true and false),
#   ref        the name of an object, which gets the partition added,
#   refs       a list of those, without order,
#   strs       a list of strings, without order,
#   urls       a list of URLs without order, the device keeps them in named entries for an SP automation,
#   dicts      a list of dictionaries described in ITEMS, without order,
#   secret     a value that the device never returns.
SETTINGS = dict(
    description=('description', 'str', tuple(t for t in TYPES if t != ACS)),
    location_specific=('locationSpecific', 'bool', (IDPC, SPS, SPC, IDPS, RES, ARS)),
    entity_id=('entityId', 'str', (IDPC, SPS, SPC, IDPS)),
    sso_binding=('ssoBinding', 'str', (IDPC,)),
    sso_uri=('ssoUri', 'str', (IDPC,)),
    idp_certificate=('idpCertificate', 'ref', (IDPC, IDPS)),
    secondary_idp_certificate=('secondaryIdpCertificate', 'ref', (IDPC,)),
    identity_location=('identityLocation', 'str', (IDPC,)),
    identity_location_attribute=('identityLocationAttribute', 'str', (IDPC,)),
    want_authn_request_signed=('wantAuthnRequestSigned', 'bool', (IDPC,)),
    want_detached_signature=('wantDetachedSignature', 'bool', (IDPC,)),
    signature_type=('signatureType', 'str', (IDPC, SPC)),
    name_qualifier=('nameQualifier', 'str', (IDPC, IDPS)),
    single_logout_uri=('singleLogoutUri', 'str', (IDPC, SPC)),
    single_logout_response_uri=('singleLogoutResponseUri', 'str', (IDPC, SPC)),
    artifact_resolution_service_addr=('artifactResolutionServiceAddr', 'str', (IDPC,)),
    artifact_resolution_service_port=('artifactResolutionServicePort', 'int', (IDPC, ARS)),
    artifact_resolution_service_url=('artifactResolutionServiceUrl', 'str', (IDPC,)),
    sign_artifact_resolution_rq=('signArtifactResolutionRq', 'bool', (IDPC,)),
    serverssl_profile_name=('serversslProfileName', 'ref', (IDPC, SPA)),
    basic_auth_username=('basicAuthUsername', 'str', (IDPC, ARS)),
    basic_auth_password=('basicAuthPassword', 'secret', (IDPC, ARS)),
    assertion_consumer_binding=('assertionConsumerBinding', 'str', (SPS,)),
    want_assertion_signed=('wantAssertionSigned', 'bool', (SPS, SPC)),
    want_assertion_encrypted=('wantAssertionEncrypted', 'bool', (SPS, SPC)),
    is_authn_request_signed=('isAuthnRequestSigned', 'bool', (SPS, SPC)),
    sp_certificate=('spCertificate', 'ref', (SPS, SPC)),
    sp_signkey=('spSignkey', 'ref', (SPS,)),
    sp_decryption_cert=('spDecryptionCert', 'ref', (SPS,)),
    sp_decryption_key=('spDecryptionKey', 'ref', (SPS,)),
    sp_host=('spHost', 'str', (SPS,)),
    sp_scheme=('spScheme', 'str', (SPS,)),
    relay_state=('relayState', 'str', (SPS, SPC)),
    provider_name=('providerName', 'str', (SPS,)),
    name_id_policy_format=('nameIdPolicyFormat', 'str', (SPS,)),
    name_id_policy_allow_create=('nameIdPolicyAllowCreate', 'bool', (SPS,)),
    name_id_policy_sp_name_qualifier=('nameIdPolicySpNameQualifier', 'str', (SPS,)),
    force_authn=('forceAuthn', 'bool', (SPS,)),
    idp_connectors=('idpConnectors', 'dicts', (SPS,)),
    auth_context_class_list=('authContextClassList', 'ref', (SPS,)),
    auth_context_comparison_method=('authContextComparisonMethod', 'str', (SPS,)),
    auth_context_methods=('authContextMethods', 'strs', (SPS,)),
    attribute_consuming_services=('attributeConsumingServices', 'dicts', (SPS,)),
    default_attribute_consuming_service=('defaultAttributeConsumingService', 'ref', (SPS,)),
    assertion_consumer_services=('assertionConsumerServices', 'dicts', (SPC,)),
    encryption_type=('encryptionType', 'str', (SPC,)),
    multi_domain_location=('multiDomainLocation', 'str', (SPC,)),
    sp_encryption_certificate=('spEncryptionCertificate', 'ref', (SPC,)),
    sp_location=('spLocation', 'str', (SPC,)),
    sp_name_qualifier=('spNameQualifier', 'str', (SPC,)),
    want_response_signed=('wantResponseSigned', 'bool', (SPC,)),
    apm_log_config=('apmLogConfig', 'ref', (IDPS,)),
    artifact_resolution_service_name=('artifactResolutionServiceName', 'ref', (IDPS,)),
    assertion_validity=('assertionValidity', 'int', (IDPS,)),
    auth_context_method=('authContextMethod', 'str', (IDPS,)),
    encrypt_subject=('encryptSubject', 'bool', (IDPS,)),
    encryption_type_subject=('encryptionTypeSubject', 'str', (IDPS,)),
    idp_certificate_session_var=('idpCertificateSessionVar', 'str', (IDPS,)),
    idp_host=('idpHost', 'str', (IDPS,)),
    idp_scheme=('idpScheme', 'str', (IDPS,)),
    idp_signkey=('idpSignkey', 'ref', (IDPS,)),
    idp_signkey_session_var=('idpSignkeySessionVar', 'str', (IDPS,)),
    key_transport_algorithm=('keyTransportAlgorithm', 'str', (IDPS,)),
    log_level=('logLevel', 'str', (IDPS,)),
    saml_profiles=('samlProfiles', 'strs', (IDPS,)),
    sp_connectors=('spConnectors', 'refs', (IDPS,)),
    subject_type=('subjectType', 'str', (IDPS,)),
    subject_value=('subjectValue', 'str', (IDPS,)),
    attributes=('attributes', 'dicts', (IDPS, ACS)),
    customization_group=('customizationGroup', 'ref', (RES,)),
    sso_config_saml=('ssoConfigSaml', 'ref', (RES, SPA)),
    publish_on_webtop=('publishOnWebtop', 'bool', (RES,)),
    artifact_resolution_service_host=('artifactResolutionServiceHost', 'str', (ARS,)),
    artifact_send_method=('artifactSendMethod', 'str', (ARS,)),
    artifact_validity=('artifactValidity', 'int', (ARS,)),
    virtual_server_name=('virtualServerName', 'ref', (ARS,)),
    want_artifact_resolution_rq_signed=('wantArtifactResolutionRqSigned', 'bool', (ARS,)),
    service_name=('serviceName', 'str', (ACS,)),
    service_description=('serviceDescription', 'str', (ACS,)),
    classes=('classes', 'dicts', (ACL,)),
    dns_resolver_name=('dnsResolverName', 'ref', (SPA,)),
    frequency=('frequency', 'int', (SPA, IDPA)),
    metadata_urls=('metadataUrls', 'urls', (SPA, IDPA)),
    sp_obj_name_tag=('spObjNameTag', 'str', (SPA,)),
    aaa_saml_server=('aaaSamlServer', 'ref', (IDPA,)),
    connection_properties=('connectionProperties', 'dicts', (IDPA,)),
    idp_matching_source=('idpMatchingSource', 'str', (IDPA,)),
    idp_obj_name_tag=('idpObjNameTag', 'str', (IDPA,)),
    metadata_matching_tag=('metadataMatchingTag', 'str', (IDPA,)),
)

# The entries of the options of kind dicts, per kind of object: (option of the entry, attribute of the API, kind of
# value). The first one identifies the entry, the entries of the task and of the device are matched by it.
ITEMS = dict(
    idp_connectors={
        SPS: [
            ('name', 'name', 'ref'),
            ('idp_matching_source', 'idpMatchingSource', 'str'),
            ('idp_matching_value', 'idpMatchingValue', 'str'),
        ],
    },
    attribute_consuming_services={
        SPS: [
            ('name', 'name', 'ref'),
            ('attribute_consuming_service_index', 'attributeConsumingServiceIndex', 'int'),
        ],
    },
    assertion_consumer_services={
        SPC: [
            ('index', 'index', 'int'),
            ('binding', 'binding', 'str'),
            ('is_default', 'isDefault', 'bool'),
            ('uri', 'uri', 'str'),
        ],
    },
    attributes={
        IDPS: [
            ('name', 'tmName', 'str'),
            ('name_format', 'nameFormat', 'str'),
            ('multi_values', 'multiValues', 'strs'),
            ('encrypt', 'encrypt', 'bool'),
            ('encryption_type', 'encryptionType', 'str'),
        ],
        ACS: [
            ('name', 'name', 'str'),
            ('attribute_name', 'attributeName', 'str'),
            ('friendly_name', 'friendlyName', 'str'),
            ('is_required', 'isRequired', 'bool'),
            ('name_format', 'nameFormat', 'str'),
        ],
    },
    classes={
        ACL: [
            ('name', 'name', 'str'),
            ('order', 'order', 'int'),
            ('value', 'value', 'str'),
        ],
    },
    connection_properties={
        IDPA: [
            ('name', 'name', 'str'),
            ('dns_resolver_name', 'dnsResolverName', 'ref'),
            ('serverssl_profile_name', 'serversslProfileName', 'ref'),
        ],
    },
)

# Options that act on the metadata or on secrets and are not settings of the object, with the kinds of object they apply
# to, and the values that mean the option is not used.
METADATA_OPTIONS = dict(
    metadata_source=IMPORT_TYPES,
    force=IMPORT_TYPES,
    metadata_cert=IMPORT_TYPES + EXPORT_TYPES,
    metadata_dest=EXPORT_TYPES,
    sign_metadata=EXPORT_TYPES,
    metadata_signkey=EXPORT_TYPES,
    update_password=(IDPC, ARS),
)

METADATA_DEFAULTS = dict(force=False, sign_metadata=False, update_password='on_create')


def normalize_metadata(content):
    """Returns exported metadata without the parts that the device changes on every export."""
    content = re.sub(br'(<(?:\w+:)?EntityDescriptor\b[^>]*?)\sID="[^"]*"', br'\1', content, count=1)
    return re.sub(br'<(?:\w+:)?Signature\b.*?</(?:\w+:)?Signature>', b'<Signature/>', content, flags=re.S)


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


def settings_for(object_type):
    return dict((option, spec) for option, spec in SETTINGS.items() if object_type in spec[2])


def normalize_value(kind, value, partition):
    """Brings a value of the task or of the device to a form that can be compared."""
    if kind == 'bool':
        return str(value).lower()
    if kind == 'int':
        return int(value)
    if kind == 'ref':
        return fq_name(partition, value) if value else value
    if kind == 'refs':
        return sorted(fq_name(partition, item) for item in to_names(value))
    if kind in ('strs', 'urls'):
        return sorted(value)
    return value


def read_item(spec, item, partition, from_api):
    """Reduces an entry of a list to the values that are present, in a form that can be compared."""
    result = {}
    for option, api_name, kind in spec:
        value = item.get(api_name if from_api else option)
        if value is None and from_api and api_name == 'tmName':
            value = item.get('name')
        if value is None:
            continue
        if kind == 'ref' and from_api and value and not value.startswith('/') and item.get('partition'):
            value = '/{0}/{1}'.format(item['partition'], value)
        result[option] = normalize_value(kind, value, partition)
    return result


def check_options(params, object_type):
    """Rejects options that do not apply to the kind of object that is managed."""
    applicable = dict((option, spec[2]) for option, spec in SETTINGS.items())
    applicable.update(METADATA_OPTIONS)
    for option, types in applicable.items():
        value = params.get(option)
        if value is None or value == METADATA_DEFAULTS.get(option) or object_type in types:
            continue
        raise F5ModuleError("The option '{0}' cannot be used with type '{1}'.".format(option, object_type))
    for option, by_type in ITEMS.items():
        allowed = [entry[0] for entry in by_type.get(object_type, [])]
        for item in params.get(option) or []:
            for key, value in item.items():
                if value is not None and key not in allowed:
                    raise F5ModuleError(
                        "The option '{0}' of '{1}' cannot be used with type '{2}'.".format(key, option, object_type)
                    )


def normalize_module_settings(params, object_type, partition):
    """Reduces the options of the task to the settings that were specified, in a form that can be compared."""
    result = {}
    for option, (dummy, kind, dummy) in settings_for(object_type).items():
        value = params.get(option)
        if value is None or kind == 'secret':
            continue
        if kind == 'dicts':
            value = [read_item(ITEMS[option][object_type], item, partition, False) for item in value]
        else:
            value = normalize_value(kind, value, partition)
        result[option] = value
    return result


def normalize_api_settings(params, object_type, partition):
    """Reduces an object read from the device to the same form as normalize_module_settings."""
    result = {}
    for option, (api_name, kind, dummy) in settings_for(object_type).items():
        if kind == 'secret':
            continue
        value = params.get(api_name)
        if value is None and isinstance(params.get('{0}Reference'.format(api_name)), dict):
            # Subcollections are returned as a reference, with the entries in it when they are expanded.
            value = params['{0}Reference'.format(api_name)].get('items', [])
        if value is None:
            continue
        if kind == 'dicts':
            value = [read_item(ITEMS[option][object_type], item, partition, True) for item in value]
        else:
            if kind == 'urls' and object_type == SPA:
                value = [item['urlValue'] for item in value]
            value = normalize_value(kind, value, partition)
        result[option] = value
    return result


def same_items(spec, want, have):
    """Tells if every entry of the task is on the device with the same values, and the device has no other entries."""
    if len(want) != len(have):
        return False
    identity = spec[0][0]
    current = dict((item.get(identity), item) for item in have)
    for item in want:
        existing = current.get(item.get(identity))
        if existing is None or any(existing.get(key) != value for key, value in item.items()):
            return False
    return True


def diff_settings(object_type, want, have):
    """Returns the settings of the task that differ from the settings on the device."""
    changes = {}
    for option, value in want.items():
        kind = SETTINGS[option][1]
        current = have.get(option)
        if kind == 'dicts':
            different = not same_items(ITEMS[option][object_type], value, current or [])
        elif kind in ('refs', 'strs', 'urls'):
            different = value != (current or [])
        elif kind in ('str', 'ref'):
            different = value != (current or '')
        else:
            different = value != current
        if different:
            changes[option] = value
    return changes


def build_payload(object_type, settings):
    """Builds the API attributes for settings in the form of normalize_module_settings."""
    payload = {}
    for option, value in settings.items():
        api_name, kind = SETTINGS[option][:2]
        if kind == 'dicts':
            spec = ITEMS[option][object_type]
            value = [
                dict((entry[1], item[entry[0]]) for entry in spec if entry[0] in item) for item in value
            ]
        elif kind == 'urls' and object_type == SPA:
            value = [dict(name='url{0}'.format(number), urlValue=url) for number, url in enumerate(value, 1)]
        payload[api_name] = value
    return payload


def report_settings(settings):
    """Turns settings into the values that are returned to the task."""
    result = {}
    for option, value in settings.items():
        if SETTINGS[option][1] == 'bool':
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
        return normalize_module_settings(self._params, self.type, self.partition)

    @property
    def secrets(self):
        """The write-only values of the task, with the names of the API."""
        result = {}
        for option, (api_name, kind, dummy) in settings_for(self.type).items():
            if kind == 'secret' and self._params.get(option) is not None:
                result[api_name] = self._params[option]
        return result

    @property
    def metadata_cert(self):
        value = self._values['metadata_cert']
        return fq_name(self.partition, value) if value else None

    @property
    def metadata_signkey(self):
        value = self._values['metadata_signkey']
        return fq_name(self.partition, value) if value else None


class ModuleManager(object):
    def __init__(self, *args, **kwargs):
        self.module = kwargs.get('module', None)
        self.connection = kwargs.get('connection', None)
        self.client = F5Client(module=self.module, client=self.connection)
        self.want = ModuleParameters(params=self.module.params)
        self.have = {}
        self.current = {}
        self.changes = {}
        self.report = {}

    def _announce_deprecations(self, result):
        warnings = result.pop('__warnings', [])
        for warning in warnings:
            self.client.module.deprecate(
                msg=warning['msg'],
                version=warning['version']
            )

    def _send(self, method, url, **kwargs):
        """Sends a request, and sends it again while the device is busy with an asynchronous task."""
        for attempt in range(BUSY_RETRIES):
            response = getattr(self.client, method)(url, **kwargs)
            busy = response['code'] == 503 and 'active asynchronous task' in str(response['contents'])
            if not busy or attempt == BUSY_RETRIES - 1:
                break
            time.sleep(BUSY_DELAY)
        return response

    def exec_module(self):
        start = datetime.now().isoformat()
        changed = False
        result = dict()
        state = self.want.state

        check_options(self.module.params, self.want.type)
        if state == 'present':
            changed = self.present()
        elif state == 'absent':
            changed = self.absent()

        result.update(report_settings(self.changes))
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

    def update(self):
        self.have = normalize_api_settings(self.current, self.want.type, self.want.partition)
        self.changes = diff_settings(self.want.type, self.want.settings, self.have)
        import_metadata = self.want.type in IMPORT_TYPES and bool(self.want.metadata_source) and self.want.force
        exporting = self.want.type in EXPORT_TYPES and bool(self.want.metadata_dest)
        set_password = bool(self.want.secrets) and self.want.update_password == 'always'
        modifying = bool(self.changes) or import_metadata or set_password
        if not modifying and not exporting:
            return False
        if self.module.check_mode:
            return modifying or (exporting and not os.path.exists(self.want.metadata_dest))
        if modifying:
            self.update_on_device(import_metadata, set_password)
        if exporting:
            return self.export_metadata() or modifying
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
        if self.want.type in EXPORT_TYPES and self.want.metadata_dest:
            self.export_metadata()
        return True

    def _uri(self):
        return '{0}/{1}'.format(PATHS[self.want.type], transform_name(self.want.partition, self.want.name))

    def _import_name(self):
        return '{0}_{1}_import.xml'.format(self.want.name, self.want.type)

    def exists(self):
        response = self._send('get', '{0}?expandSubcollections=true'.format(self._uri()))
        if response['code'] == 404:
            return False
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])
        self.current = response['contents']
        return True

    def _settings_payload(self, include_secrets):
        payload = build_payload(self.want.type, self.changes)
        if include_secrets:
            payload.update(self.want.secrets)
        return payload

    def _import_payload(self):
        """Uploads the metadata file and returns the attributes that import it."""
        source = self.want.metadata_source
        if not os.path.isfile(source):
            raise F5ModuleError("The metadata file '{0}' does not exist.".format(source))
        self.upload_file_to_device(source, self._import_name())
        payload = dict(importMetadata='/var/config/rest/downloads/{0}'.format(self._import_name()))
        if self.want.metadata_cert:
            payload['metadataCert'] = self.want.metadata_cert
        self.report['metadata_imported'] = True
        return payload

    def create_on_device(self):
        params = dict(name=self.want.name, partition=self.want.partition)
        importing = self.want.type in IMPORT_TYPES and bool(self.want.metadata_source)
        if importing:
            # The import sets properties of its own, so the settings of the task are applied after it.
            params.update(self._import_payload())
        else:
            params.update(self._settings_payload(True))
        try:
            response = self._send('post', PATHS[self.want.type], data=params)
            if response['code'] not in [200, 201, 202]:
                raise F5ModuleError(response['contents'])
        finally:
            if importing:
                self.remove_file_from_device('/var/config/rest/downloads/{0}'.format(self._import_name()))
        if importing:
            payload = self._settings_payload(True)
            if payload:
                self._patch(payload)
        return True

    def update_on_device(self, import_metadata, set_password):
        if import_metadata:
            try:
                self._patch(self._import_payload())
            finally:
                self.remove_file_from_device('/var/config/rest/downloads/{0}'.format(self._import_name()))
        payload = self._settings_payload(set_password)
        if payload:
            self._patch(payload)

    def _patch(self, params):
        response = self._send('patch', self._uri(), data=params)
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])

    def remove_from_device(self):
        response = self._send('delete', self._uri())
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])

    def upload_file_to_device(self, source, name):
        url = '/mgmt/shared/file-transfer/uploads'
        try:
            self.client.plugin.upload_file(url, source, name)
        except F5ModuleError:
            raise F5ModuleError('Failed to upload the metadata file.')

    def remove_file_from_device(self, path):
        response = self._send('post', '/mgmt/tm/util/unix-rm/', data=dict(command='run', utilCmdArgs=path))
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])

    def export_metadata(self):
        """Exports the metadata of the object on the device and saves it locally, returns True if the file changed."""
        name = '{0}_{1}_metadata.xml'.format(self.want.name, self.want.type)
        work_file = '/shared/tmp/{0}'.format(name)
        download_file = '/shared/images/{0}'.format(name)
        params = dict(metadataFile=work_file)
        if self.want.sign_metadata:
            if not self.want.metadata_cert or not self.want.metadata_signkey:
                raise F5ModuleError("Signing the metadata requires 'metadata_cert' and 'metadata_signkey'.")
            params.update(
                exportMetadata='with-signing', metadataCert=self.want.metadata_cert,
                metadataSignkey=self.want.metadata_signkey
            )
        else:
            params['exportMetadata'] = 'no-signing'

        self._patch(params)

        response = self._send(
            'post', '/mgmt/tm/util/unix-mv/', data=dict(command='run', utilCmdArgs='{0} {1}'.format(work_file, download_file))
        )
        if response['code'] not in [200, 201, 202]:
            raise F5ModuleError(response['contents'])
        if 'cannot stat' in response['contents'].get('commandResult', ''):
            raise F5ModuleError(response['contents']['commandResult'])

        handle, downloaded = tempfile.mkstemp(suffix='.xml')
        os.close(handle)
        try:
            self.client.plugin.download_file('/mgmt/cm/autodeploy/software-image-downloads/{0}'.format(name), downloaded)
            with open(downloaded, 'rb') as source:
                content = source.read()
        finally:
            os.remove(downloaded)
            self.remove_file_from_device(download_file)

        dest = self.want.metadata_dest
        if os.path.isfile(dest):
            with open(dest, 'rb') as existing:
                if normalize_metadata(existing.read()) == normalize_metadata(content):
                    return False
        with open(dest, 'wb') as target:
            target.write(content)
        self.report['metadata_dest'] = dest
        return True


class ArgumentSpec(object):
    def __init__(self):
        self.supports_check_mode = True
        argument_spec = dict(
            type=dict(required=True, choices=TYPES),
            name=dict(required=True),
            description=dict(),
            location_specific=dict(type='bool'),
            entity_id=dict(),
            sso_binding=dict(choices=['http-post', 'http-redirect']),
            sso_uri=dict(),
            idp_certificate=dict(),
            secondary_idp_certificate=dict(),
            identity_location=dict(choices=['attribute', 'subject']),
            identity_location_attribute=dict(),
            want_authn_request_signed=dict(type='bool'),
            want_detached_signature=dict(type='bool'),
            signature_type=dict(choices=['rsa-sha1', 'rsa-sha256', 'rsa-sha384', 'rsa-sha512']),
            name_qualifier=dict(),
            single_logout_uri=dict(),
            single_logout_response_uri=dict(),
            artifact_resolution_service_addr=dict(),
            artifact_resolution_service_port=dict(type='int'),
            artifact_resolution_service_url=dict(),
            sign_artifact_resolution_rq=dict(type='bool'),
            serverssl_profile_name=dict(),
            basic_auth_username=dict(),
            basic_auth_password=dict(no_log=True),
            update_password=dict(choices=['always', 'on_create'], default='on_create'),
            metadata_source=dict(type='path'),
            force=dict(type='bool', default=False),
            metadata_cert=dict(),
            assertion_consumer_binding=dict(choices=['http-post', 'http-artifact']),
            want_assertion_signed=dict(type='bool'),
            want_assertion_encrypted=dict(type='bool'),
            is_authn_request_signed=dict(type='bool'),
            sp_certificate=dict(),
            sp_signkey=dict(no_log=False),
            sp_decryption_cert=dict(),
            sp_decryption_key=dict(no_log=False),
            sp_host=dict(),
            sp_scheme=dict(choices=['http', 'https']),
            relay_state=dict(),
            provider_name=dict(),
            name_id_policy_format=dict(),
            name_id_policy_allow_create=dict(type='bool'),
            name_id_policy_sp_name_qualifier=dict(),
            force_authn=dict(type='bool'),
            idp_connectors=dict(
                type='list',
                elements='dict',
                options=dict(
                    name=dict(required=True),
                    idp_matching_source=dict(),
                    idp_matching_value=dict(),
                )
            ),
            auth_context_class_list=dict(),
            auth_context_comparison_method=dict(choices=['better', 'exact', 'maximum', 'minimum']),
            auth_context_methods=dict(type='list', elements='str'),
            attribute_consuming_services=dict(
                type='list',
                elements='dict',
                options=dict(
                    name=dict(required=True),
                    attribute_consuming_service_index=dict(type='int'),
                )
            ),
            default_attribute_consuming_service=dict(),
            assertion_consumer_services=dict(
                type='list',
                elements='dict',
                options=dict(
                    index=dict(type='int', required=True),
                    binding=dict(choices=['http-artifact', 'http-post', 'paos']),
                    is_default=dict(type='bool'),
                    uri=dict(),
                )
            ),
            encryption_type=dict(choices=['aes128', 'aes192', 'aes256']),
            multi_domain_location=dict(),
            sp_encryption_certificate=dict(),
            sp_location=dict(choices=['external', 'internal', 'internal-multi-domain']),
            sp_name_qualifier=dict(),
            want_response_signed=dict(type='bool'),
            apm_log_config=dict(),
            artifact_resolution_service_name=dict(),
            assertion_validity=dict(type='int'),
            auth_context_method=dict(),
            encrypt_subject=dict(type='bool'),
            encryption_type_subject=dict(choices=['aes128', 'aes192', 'aes256']),
            idp_certificate_session_var=dict(),
            idp_host=dict(),
            idp_scheme=dict(choices=['http', 'https']),
            idp_signkey=dict(no_log=False),
            idp_signkey_session_var=dict(no_log=False),
            key_transport_algorithm=dict(choices=['rsa-oaep', 'rsa-v1.5']),
            log_level=dict(choices=['alert', 'crit', 'debug', 'emerg', 'err', 'info', 'notice', 'warn']),
            saml_profiles=dict(type='list', elements='str', choices=['ecp', 'web-browser-sso']),
            sp_connectors=dict(type='list', elements='str'),
            subject_type=dict(choices=[
                'email-address', 'kerberos', 'transient', 'win-domain-qualified-name', 'entity', 'persistent',
                'unspecified', 'x509-subject'
            ]),
            subject_value=dict(),
            attributes=dict(
                type='list',
                elements='dict',
                options=dict(
                    name=dict(required=True),
                    attribute_name=dict(),
                    friendly_name=dict(),
                    is_required=dict(type='bool'),
                    name_format=dict(),
                    multi_values=dict(type='list', elements='str'),
                    encrypt=dict(type='bool'),
                    encryption_type=dict(choices=['aes128', 'aes192', 'aes256']),
                )
            ),
            customization_group=dict(),
            sso_config_saml=dict(),
            publish_on_webtop=dict(type='bool'),
            artifact_resolution_service_host=dict(),
            artifact_send_method=dict(choices=['http-post', 'http-redirect']),
            artifact_validity=dict(type='int'),
            virtual_server_name=dict(),
            want_artifact_resolution_rq_signed=dict(type='bool'),
            service_name=dict(),
            service_description=dict(),
            classes=dict(
                type='list',
                elements='dict',
                options=dict(
                    name=dict(required=True),
                    order=dict(type='int'),
                    value=dict(),
                )
            ),
            dns_resolver_name=dict(),
            frequency=dict(type='int'),
            metadata_urls=dict(type='list', elements='str'),
            sp_obj_name_tag=dict(),
            aaa_saml_server=dict(),
            connection_properties=dict(
                type='list',
                elements='dict',
                options=dict(
                    name=dict(required=True),
                    dns_resolver_name=dict(),
                    serverssl_profile_name=dict(),
                )
            ),
            idp_matching_source=dict(),
            idp_obj_name_tag=dict(),
            metadata_matching_tag=dict(),
            metadata_dest=dict(type='path'),
            sign_metadata=dict(type='bool', default=False),
            metadata_signkey=dict(no_log=False),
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
