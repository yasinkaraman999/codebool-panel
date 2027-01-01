"""Pure validation rules for the per-domain DNS API (no database, no helper)."""
import pytest
from fastapi import HTTPException

import dns_api


def test_zone_normalization_and_rejection():
    assert dns_api.normalize_zone('Demo.Test.') == 'demo.test'
    with pytest.raises(ValueError):
        dns_api.normalize_zone('not a zone')


def test_resolve_zone_picks_longest_ancestor():
    zones = ['demo.test', 'b.demo.test', 'other.test']
    assert dns_api.resolve_zone('a.b.demo.test', zones) == 'b.demo.test'
    assert dns_api.resolve_zone('demo.test', zones) == 'demo.test'
    assert dns_api.resolve_zone('www.other.test', zones) == 'other.test'
    assert dns_api.resolve_zone('outside.example', zones) is None


@pytest.mark.parametrize('value,expected', [
    ('www', 'www.demo.test'),
    ('@', 'demo.test'),
    ('', 'demo.test'),
    ('WWW.DEMO.TEST.', 'www.demo.test'),
])
def test_owner_names_are_normalized(value, expected):
    assert dns_api.validate_name(value, 'demo.test', 'demo.test', 'A') == expected


@pytest.mark.parametrize('value', [
    'www.other.com', 'evil..demo.test', '-bad.demo.test', 'demo.test.evil.com',
])
def test_owner_names_outside_domain_are_rejected(value):
    with pytest.raises(HTTPException) as error:
        dns_api.validate_name(value, 'demo.test', 'demo.test', 'A')
    assert error.value.status_code == 422


def test_dotted_relative_name_is_rejected_for_non_srv():
    with pytest.raises(HTTPException):
        dns_api.validate_name('api.v2', 'demo.test', 'demo.test', 'A')


def test_owner_must_stay_inside_enclosing_zone():
    with pytest.raises(HTTPException):
        dns_api.validate_name('x.other.test', 'other.test', 'demo.test', 'A')


def test_srv_service_labels_are_allowed():
    assert dns_api.validate_name('_sip._tcp', 'demo.test', 'demo.test', 'SRV') \
        == '_sip._tcp.demo.test'


def test_non_srv_underscore_label_is_rejected():
    with pytest.raises(HTTPException):
        dns_api.validate_name('_dmarc.demo.test', 'demo.test', 'demo.test', 'A')


@pytest.mark.parametrize('value,expected', [
    ('10.0.0.1', '10.0.0.1'),
    ('0.0.0.0', '0.0.0.0'),
    ('255.255.255.255', '255.255.255.255'),
])
def test_ipv4_content(value, expected):
    assert dns_api.content_raw('A', value, None) == expected


@pytest.mark.parametrize('value', ['10.0.0.256', '010.0.0.1', '10.0.0.1/24', 'host'])
def test_ipv4_rejects_invalid(value):
    with pytest.raises(HTTPException):
        dns_api.content_raw('A', value, None)


def test_ipv6_content_is_canonical():
    assert dns_api.content_raw('AAAA', '2001:0DB8::1', None) == '2001:db8::1'


def test_ipv6_rejects_invalid():
    with pytest.raises(HTTPException):
        dns_api.content_raw('AAAA', '2001:db8:::1', None)


def test_cname_content_is_absolute_and_self_loop_rejected():
    assert dns_api.content_raw('CNAME', 'Target.Demo.Test.', None,
                               'www.demo.test') == 'target.demo.test.'
    with pytest.raises(HTTPException):
        dns_api.content_raw('CNAME', 'www.demo.test', None, 'www.demo.test')


def test_mx_requires_priority_and_absolute_target():
    assert dns_api.content_raw('MX', 'mail.demo.test', 10) == '10 mail.demo.test.'
    assert dns_api.content_raw('MX', '.', 0) == '0 .'
    with pytest.raises(HTTPException):
        dns_api.content_raw('MX', 'mail.demo.test', None)
    with pytest.raises(HTTPException):
        dns_api.content_raw('MX', 'mail.demo.test', 70000)


def test_txt_quotes_and_escapes():
    assert dns_api.content_raw('TXT', 'v=spf1 a -all', None) == '"v=spf1 a -all"'
    assert dns_api.content_raw('TXT', 'he said "hi"', None) == '"he said \\"hi\\""'


def test_txt_long_value_is_chunked():
    raw = dns_api.content_raw('TXT', 'a' * 300, None)
    assert raw.count('"') == 4
    assert len(raw.split()) == 2


@pytest.mark.parametrize('value', ['line\nbreak', 'tab\there', 'null\x00byte'])
def test_txt_rejects_control_characters(value):
    with pytest.raises(HTTPException):
        dns_api.content_raw('TXT', value, None)


def test_srv_accepts_priority_field_or_full_content():
    assert dns_api.content_raw('SRV', '5 443 sip.demo.test', 10,
                               '_sip._tcp.demo.test') == '10 5 443 sip.demo.test.'
    assert dns_api.content_raw('SRV', '10 5 443 sip.demo.test', None,
                               '_sip._tcp.demo.test') == '10 5 443 sip.demo.test.'
    assert dns_api.content_raw('SRV', '0 443 .', 10,
                               '_sip._tcp.demo.test') == '10 0 443 .'


@pytest.mark.parametrize('content,priority', [
    ('5 443', 10), ('5 0 443 host', 10), ('5 99999 host', 10), ('x 443 host', 10),
])
def test_srv_rejects_bad_content(content, priority):
    with pytest.raises(HTTPException):
        dns_api.content_raw('SRV', content, priority, '_sip._tcp.demo.test')


def test_srv_requires_service_label():
    with pytest.raises(HTTPException):
        dns_api.content_raw('SRV', '5 443 host.demo.test', 10, 'sip.demo.test')


def test_caa_content_is_normalized():
    assert dns_api.content_raw('CAA', '0 issue "letsencrypt.org"', None) \
        == '0 issue "letsencrypt.org"'
    assert dns_api.content_raw('CAA', '128 iodef mailto:x@demo.test', None) \
        == '128 iodef "mailto:x@demo.test"'


@pytest.mark.parametrize('value', ['issue "x"', '999 issue "x"', '0 issue ""', '0 issue "a"b"'])
def test_caa_rejects_invalid(value):
    with pytest.raises(HTTPException):
        dns_api.content_raw('CAA', value, None)


@pytest.mark.parametrize('ttl', [59, 0, -1, 86401, 10 ** 9])
def test_ttl_bounds(ttl):
    with pytest.raises(HTTPException):
        dns_api.validate_ttl(ttl)


def test_ttl_default_and_bounds_are_inclusive():
    assert dns_api.validate_ttl(None) == dns_api.DEFAULT_TTL
    assert dns_api.validate_ttl(60) == 60
    assert dns_api.validate_ttl(86400) == 86400
    with pytest.raises(HTTPException):
        dns_api.validate_ttl(True)


def test_display_content_splits_priority():
    assert dns_api.display_content('MX', '10 mail.demo.test.') == ('mail.demo.test', 10)
    assert dns_api.display_content('SRV', '10 5 443 sip.demo.test.') \
        == ('5 443 sip.demo.test', 10)
    assert dns_api.display_content('CNAME', 'demo.test.') == ('demo.test', None)
    assert dns_api.display_content('TXT', '"x"') == ('"x"', None)


def test_record_id_is_stable_and_ignores_ttl():
    first = dns_api.record_id('www.demo.test', 'A', '10.0.0.1')
    assert first == dns_api.record_id('www.demo.test', 'A', '10.0.0.1')
    assert first != dns_api.record_id('www.demo.test', 'A', '10.0.0.2')
    assert first.startswith('r') and len(first) == 25


def test_parse_zone_and_digest():
    payload = {'name': 'demo.test.', 'kind': 'Native', 'serial': 7,
               'rrsets': [
                   {'name': 'demo.test.', 'type': 'A', 'ttl': 60,
                    'records': [{'content': '10.0.0.1', 'disabled': False}]},
                   {'name': 'www.demo.test.', 'type': 'CNAME', 'ttl': 60,
                    'records': [{'content': 'demo.test.', 'disabled': False}]},
               ]}
    snapshot = dns_api.parse_zone(payload)
    assert snapshot['name'] == 'demo.test' and snapshot['serial'] == 7
    assert set(snapshot['rrsets']) == {('demo.test', 'A'), ('www.demo.test', 'CNAME')}
    assert len(dns_api.snapshot_digest(snapshot)) == 64
    changed = dns_api.parse_zone({**payload, 'rrsets': payload['rrsets'][:1]})
    assert dns_api.snapshot_digest(snapshot) != dns_api.snapshot_digest(changed)


def test_diff_produces_replace_and_delete():
    before = {('a.demo.test', 'A'): {'ttl': 60, 'records': [
        {'content': '10.0.0.1', 'disabled': False}]},
        ('old.demo.test', 'TXT'): {'ttl': 60, 'records': [
            {'content': '"x"', 'disabled': False}]}}
    after = {('a.demo.test', 'A'): {'ttl': 120, 'records': [
        {'content': '10.0.0.1', 'disabled': False},
        {'content': '10.0.0.2', 'disabled': False}]}}
    changes = dns_api.diff_rrsets(before, after)
    assert {'name': 'old.demo.test', 'type': 'TXT', 'op': 'delete'} in changes
    # Deletes are emitted first so a CNAME can be removed before an A is added
    # at the same owner (PowerDNS applies rrsets in payload order).
    assert changes[0]['op'] == 'delete'
    replace = [item for item in changes if item['op'] == 'replace'][0]
    assert replace['ttl'] == 120
    assert [record['content'] for record in replace['records']] \
        == ['10.0.0.1', '10.0.0.2']


def test_warnings_report_managed_and_conflicts():
    snapshot = dns_api.parse_zone({
        'name': 'demo.test.', 'serial': 1,
        'rrsets': [
            {'name': 'demo.test.', 'type': 'NS', 'ttl': 60,
             'records': [{'content': 'ns.demo.test.', 'disabled': False}]},
            {'name': 'www.demo.test.', 'type': 'CNAME', 'ttl': 60,
             'records': [{'content': 'demo.test.', 'disabled': False}]},
            {'name': 'www.demo.test.', 'type': 'TXT', 'ttl': 60,
             'records': [{'content': '"x"', 'disabled': False}]},
        ]})
    codes = {warning['code'] for warning in dns_api.zone_warnings(snapshot)}
    assert {'managed_ns', 'cname_conflict'} <= codes


def test_rbac_predicates():
    root = {'id': 'u-root', 'role': 'superadmin'}
    reseller = {'id': 'u-r1', 'role': 'reseller'}
    customer = {'id': 'u-c1', 'role': 'customer'}
    row = {'owner_user_id': 'u-c1', 'reseller_id': 'u-r1'}
    assert dns_api.visible_domain(root, row) and dns_api.can_write(root, row)
    assert dns_api.visible_domain(reseller, row) and dns_api.can_write(reseller, row)
    assert dns_api.visible_domain(customer, row)
    assert not dns_api.can_write(customer, row)
    other = {'id': 'u-r2', 'role': 'reseller'}
    assert not dns_api.visible_domain(other, row)


def test_helper_main_rejects_unknown_action(capsys):
    assert dns_api.main(['nope']) == 2
    assert 'Unsupported action' in capsys.readouterr().out


def test_txt_service_labels_allow_underscore():
    assert dns_api.validate_name('_dmarc.demo.test', 'demo.test', 'demo.test',
                                 'TXT') == '_dmarc.demo.test'
    assert dns_api.validate_name('default._domainkey', 'demo.test', 'demo.test',
                                 'TXT') == 'default._domainkey.demo.test'
