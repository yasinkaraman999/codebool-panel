"""Cross-tenant hostname isolation: pure rules (no database needed).

A domain may not be created at, under or above another subscription's live
domain, the panel/mail hostnames are reserved, and the DNS router only ever
picks a zone whose apex belongs to the caller's own subscription.
"""
import dns_api
import subscription_api as sa


def test_hosts_overlap_covers_equal_child_and_parent():
    assert sa.hosts_overlap('victim.test', 'victim.test')
    assert sa.hosts_overlap('shop.victim.test', 'victim.test')
    assert sa.hosts_overlap('victim.test', 'a.b.victim.test')
    assert sa.hosts_overlap('Shop.Victim.Test.', 'victim.test')
    assert not sa.hosts_overlap('evilvictim.test', 'victim.test')
    assert not sa.hosts_overlap('victim.test.evil', 'victim.test')
    assert not sa.hosts_overlap('', 'victim.test')


def test_panel_hostnames_come_from_browser_origins_and_panel_host():
    env = {'CONTROL_BROWSER_ORIGINS': 'https://cp1.example.net, http://127.0.0.1:18880',
           'KATMAN_PANEL_HOST': 'Panel.Example.Net'}
    assert sa.panel_hostnames(env) == {'cp1.example.net', '127.0.0.1', 'panel.example.net'}
    assert sa.panel_hostnames({}) == set()


def test_reserved_names_and_their_children_are_refused_but_parents_are_not():
    reserved = {'cp1.example.net', 'mail.example.net'}
    assert sa.reserved_conflict('cp1.example.net', reserved)
    assert sa.reserved_conflict('x.cp1.example.net', reserved)
    assert sa.reserved_conflict('MAIL.example.net.', reserved)
    assert not sa.reserved_conflict('example.net', reserved)
    assert not sa.reserved_conflict('cp10.example.net', reserved)


class FakeDb:
    """Answers the two queries hostname_conflict issues."""

    def __init__(self, domains, mail_host=None):
        self.domains = domains  # [(hostname, subscription_id)]
        self.mail_host = mail_host

    def execute(self, query, params=()):
        db = self

        class Result:
            def fetchone(self):
                if 'mail_hosting_settings' in query:
                    return {'hostname': db.mail_host} if db.mail_host else None
                sub, host = params[0], params[1]
                for hostname, owner in db.domains:
                    if owner != sub and sa.hosts_overlap(hostname, host):
                        return {'hit': 1}
                return None
        return Result()


def test_hostname_conflict_messages(monkeypatch):
    monkeypatch.setenv('CONTROL_BROWSER_ORIGINS', 'https://cp1.example.net')
    monkeypatch.delenv('KATMAN_PANEL_HOST', raising=False)
    db = FakeDb([('victim.test', 'sub-a'), ('blog.mine.test', 'sub-b')],
                mail_host='mail.example.net')
    assert sa.hostname_conflict(db, 'shop.victim.test', 'sub-b') == sa.HOSTNAME_OVERLAP_MESSAGE
    assert sa.hostname_conflict(db, 'shop.victim.test', None) == sa.HOSTNAME_OVERLAP_MESSAGE
    assert sa.hostname_conflict(db, 'shop.victim.test', 'sub-a') is None
    assert sa.hostname_conflict(db, 'cp1.example.net', None) == sa.HOSTNAME_RESERVED_MESSAGE
    assert sa.hostname_conflict(db, 'mail.example.net', 'sub-a') == sa.HOSTNAME_RESERVED_MESSAGE
    assert sa.hostname_conflict(db, 'mail.example.net', 'sub-a',
                                check_reserved=False) is None
    assert sa.hostname_conflict(db, 'other.test', 'sub-b') is None


def test_dns_router_never_picks_a_foreign_zone():
    zones = ['victim.test', 'mine.test', 'deep.mine.test']
    # shop.victim.test belongs to another subscription than victim.test: no zone.
    assert dns_api.resolve_zone('shop.victim.test', zones) == 'victim.test'
    assert dns_api.resolve_owned_zone('shop.victim.test', zones, {'shop.victim.test'}) is None
    # Same-subscription nesting still resolves to the longest own zone.
    assert dns_api.resolve_owned_zone('x.deep.mine.test', zones,
                                      {'mine.test', 'deep.mine.test'}) == 'deep.mine.test'
    assert dns_api.resolve_owned_zone('blog.mine.test', zones, {'mine.test'}) == 'mine.test'
    # A foreign longer zone is skipped in favour of the own shorter one.
    assert dns_api.resolve_owned_zone('x.deep.mine.test', zones, {'mine.test'}) == 'mine.test'
    # The domain's own apex zone is always allowed.
    assert dns_api.resolve_owned_zone('mine.test', zones, set()) == 'mine.test'
