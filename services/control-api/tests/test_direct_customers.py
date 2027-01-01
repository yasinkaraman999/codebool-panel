"""Plesk-style ownership: customers may belong directly to the administrator."""
from database import connect
from tests.test_identity import auth  # noqa: F401 - fixture


def test_superadmin_creates_a_direct_customer(auth):
    client, admin, login, user, password, dsn = auth
    direct = user('direct1', 'customer')                     # no reseller
    assert direct['reseller_id'] is None
    empty = client.post('/users', headers=admin, json={
        'username': 'direct2', 'password': password, 'role': 'customer', 'reseller_id': ''})
    assert empty.status_code == 201 and empty.json()['reseller_id'] is None
    with connect(dsn) as db:
        assert db.execute("SELECT count(*) AS n FROM users WHERE role='customer' AND reseller_id IS NULL"
                          ).fetchone()['n'] == 2
    # the direct customer can log in and sees only its own (empty) workspace
    own = login('direct1')
    assert client.get('/sites', headers=own).json() == {'sites': []}


def test_reseller_customers_still_require_their_reseller(auth):
    client, admin, login, user, password, dsn = auth
    reseller = user('rr1', 'reseller')
    assert client.put('/resellers/' + reseller['id'] + '/quota', headers=admin, json={
        'max_customers': 1, 'max_sites': 1, 'ram_mb': 256, 'cpu_millis': 500}).status_code == 200
    as_reseller = login('rr1')
    # a reseller cannot create an administrator-owned customer
    orphan = client.post('/users', headers=as_reseller, json={
        'username': 'orphan', 'password': password, 'role': 'customer', 'reseller_id': None})
    assert orphan.status_code == 403
    mine = user('mine', 'customer', reseller['id'], headers=as_reseller)
    assert mine['reseller_id'] == reseller['id']
    # reseller quota still applies to reseller customers
    over = client.post('/users', headers=as_reseller, json={
        'username': 'second', 'password': password, 'role': 'customer', 'reseller_id': reseller['id']})
    assert over.status_code == 409


def test_non_customers_never_get_a_reseller(auth):
    client, admin, login, user, password, dsn = auth
    reseller = user('rr2', 'reseller')
    bad = client.post('/users', headers=admin, json={
        'username': 'weird', 'password': password, 'role': 'reseller', 'reseller_id': reseller['id']})
    assert bad.status_code == 422
    with connect(dsn) as db:
        try:
            db.execute("INSERT INTO users(id,username,password_hash,role,reseller_id)"
                       " VALUES('x1','x1','h','superadmin',%s)", (reseller['id'],))
        except Exception as error:  # noqa: BLE001
            assert 'users_reseller_role_check' in str(error)
        else:
            raise AssertionError('constraint missing')


def test_root_helpers_admit_a_direct_customers_site(auth):
    """The root provisioner must find the manifest of a direct customer's site."""
    import re
    import uuid as uuidlib
    from pathlib import Path
    client, admin, login, user, password, dsn = auth
    direct = user('direct3', 'customer')
    site_id = str(uuidlib.uuid4())
    with connect(dsn) as db:
        db.execute("INSERT INTO sites(id,domain,runtime,owner_id,ram_mb,cpu_millis,kind,profile,state)"
                   " VALUES(%s,'direct3.example.org','php-fpm',%s,128,250,'php','micro','provisioning')",
                   (site_id, direct['id']))
    source = Path(__file__).resolve().parents[1].joinpath('site_helper.py').read_text()
    query = re.search(r'query="(SELECT json_build_object.*?)"\n', source).group(1)
    query = query.replace("'\"+identifier+\"'", "'%s'" % site_id)
    with connect(dsn) as db:
        row = db.execute(query).fetchone()
        assert row and list(row.values())[0]['owner_id'] == direct['id']
        db.execute('UPDATE users SET enabled=false WHERE id=%s', (direct['id'],))
        assert db.execute(query).fetchone() is None
