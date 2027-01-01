"""Self-contained tests: python3 services/control-api/tests/test_local_network.py."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
from uuid import uuid4

SOURCE=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('local_network_helper',SOURCE/'local_network_helper.py')
h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)


class DNS:
    def __init__(self,zones=None):self.zones=copy.deepcopy(zones or []);self.posts=0;self.interrupt=False;self.down=False
    def request(self,method,suffix,body=None):
        if self.down:raise RuntimeError('DNS unavailable')
        if method=='GET':return copy.deepcopy(self.zones if suffix=='' else self.zones[0])
        if method=='POST':
            self.posts+=1;self.zones.append(copy.deepcopy(body))
            if self.interrupt:self.interrupt=False;raise RuntimeError('Response lost')
            return body
        raise AssertionError(method)


def example():
    return {'id':str(uuid4()),'domain':'app.test','owner_id':str(uuid4()),'kind':'php','profile':'micro','generation':1}


def fake_root_stat(s,clear_write=False):
    values=list(s);values[4]=0
    if clear_write:values[0]&=~0o022
    return os.stat_result(values)


class LocalNetworkTests(unittest.TestCase):
    def test_canonical_uuid_and_local_domain(self):
        m=example();self.assertEqual(h.validate_manifest(m,m['id']),m)
        for invalid in ['APP.test','app.com','www.app.test','*.app.test','app.test.','app.test\n','app..test','a;id.test','php.demo.test','test']:
            with self.subTest(invalid=invalid),self.assertRaises(ValueError):h.domain(invalid)
        for invalid in [m['id'].upper(),m['id'].replace('-',''),'../'+m['id']]:
            with self.assertRaises(ValueError):h.canonical_uuid(invalid)
        with self.assertRaises(ValueError):h.validate_manifest({**m,'generation':True},m['id'])

    def test_overlap_is_label_bounded(self):
        self.assertTrue(h.overlaps('a.app.test.','app.test'))
        self.assertTrue(h.overlaps('app.test','app.test.'))
        self.assertFalse(h.overlaps('evilapp.test','app.test'))

    def test_private_path_guards_reject_symlink_fifo_hardlink_and_group_write(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve();leaf=root/'key';leaf.write_text('secret');leaf.chmod(0o600)
            original=Path.lstat
            def lstat(path):return fake_root_stat(original(path),clear_write=path!=leaf)
            with patch.object(Path,'lstat',lstat):
                h.trusted(leaf,private=True)
                leaf.chmod(0o640)
                with self.assertRaises(RuntimeError):h.trusted(leaf,private=True)
                leaf.chmod(0o620)
                with self.assertRaises(RuntimeError):h.trusted(leaf)
                leaf.unlink();os.mkfifo(leaf,0o600)
                with self.assertRaises(RuntimeError):h.trusted(leaf)
                leaf.unlink();leaf.symlink_to(root)
                with self.assertRaises(RuntimeError):h.trusted(leaf)
                leaf.unlink();leaf.write_text('key');leaf.chmod(0o600);os.link(leaf,root/'hard')
                with self.assertRaises(RuntimeError):h.trusted(leaf)

    def test_zone_create_and_replay_do_not_rewrite(self):
        m=example();state={'stage':'validated'};api=DNS();saved=[]
        with patch.object(h,'command',return_value=(h.VM_IP+'\n').encode()):
            h.reconcile_dns(api,m,state,lambda:saved.append(state['stage']))
            self.assertEqual(state['stage'],'dns_verified')
            h.reconcile_dns(api,m,state,lambda:None)
        self.assertEqual(api.posts,1);self.assertEqual(saved,['zone_creating','dns_verified'])

    def test_lost_create_ack_resumes_only_bound_zone(self):
        m=example();state={'stage':'validated'};api=DNS();api.interrupt=True
        with self.assertRaises(RuntimeError):h.reconcile_dns(api,m,state,lambda:None)
        self.assertEqual(state['stage'],'zone_creating')
        with patch.object(h,'command',return_value=(h.VM_IP+'\n').encode()):h.reconcile_dns(api,m,state,lambda:None)
        self.assertEqual(api.posts,1);self.assertEqual(state['stage'],'dns_verified')

    def test_unmanaged_exact_ancestor_and_child_zones_fail_closed(self):
        m=example()
        for name in ['app.test.','test.','child.app.test.','www.app.test.']:
            api=DNS([{'name':name}]);before=copy.deepcopy(api.zones)
            with self.subTest(name=name),self.assertRaises(RuntimeError):h.reconcile_dns(api,m,{'stage':'validated'},lambda:None)
            self.assertEqual(api.posts,0);self.assertEqual(api.zones,before)

    def test_zone_owner_content_extra_record_and_disabled_record_drift(self):
        m=example();base={'name':'app.test.','account':m['id'],'kind':'Native','rrsets':h.rrsets(m)}
        self.assertTrue(h.zone_matches(base,m))
        variants=[{**base,'account':str(uuid4())},{**base,'dnssec':True}]
        changed=copy.deepcopy(base);changed['rrsets'][2]['records'][0]['content']='127.0.0.2';variants.append(changed)
        extra=copy.deepcopy(base);extra['rrsets'].append({'name':'evil.app.test.','type':'A','ttl':60,'records':[{'content':'127.0.0.1'}]});variants.append(extra)
        disabled=copy.deepcopy(base);disabled['rrsets'][0]['records'][0]['disabled']=True;variants.append(disabled)
        for zone in variants:self.assertFalse(h.zone_matches(zone,m))

    def test_api_failure_leaves_previous_zone_and_stage(self):
        m=example();api=DNS([{'name':'app.test.','account':m['id'],'kind':'Native','rrsets':h.rrsets(m)}]);api.down=True
        before=copy.deepcopy(api.zones);state={'stage':'ready'}
        with self.assertRaises(RuntimeError):h.reconcile_dns(api,m,state,lambda:self.fail('Must not publish'))
        self.assertEqual(api.zones,before);self.assertEqual(state,{'stage':'ready'})

    def test_http_client_uses_only_loopback_and_secret_header(self):
        connection=unittest.mock.MagicMock();response=connection.getresponse.return_value;response.status=200;response.read.return_value=b'[]'
        with patch.object(h,'read',return_value=b'a'*64),patch.object(h.http.client,'HTTPConnection',return_value=connection) as client:
            api=h.PowerDNS();self.assertEqual(api.request('GET',''),[])
        client.assert_called_once_with('127.0.0.1',8081,timeout=5)
        self.assertEqual(connection.request.call_args.args[3]['X-API-Key'],'a'*64)

    def test_import_keeps_new_certificate_paths_and_restores_release_root(self):
        original=b'root /opt/cloudpanel-releases/site/release;\nssl_certificate /old.crt;\nssl_certificate_key /old.key;\n'
        imported=b'root /home/site/htdocs/app.test;\nssl_certificate /new.crt;\nssl_certificate_key /new.key;\n'
        current=[original];commands=[]
        def command(args,timeout=30):
            commands.append(args)
            if args[0]=='/usr/bin/clpctl':current[0]=imported
            return b''
        def atomic(path,data,private=True):current[0]=data
        with patch.object(h,'read',side_effect=lambda *a,**kw:current[0]),patch.object(h,'atomic',side_effect=atomic),patch.object(h,'command',side_effect=command),patch.object(h,'tls_paths'),patch.object(h,'imported_key'):
            h._install_certificate(example(),Path('/protected/leaf.crt'),Path('/protected/leaf.key'))
        self.assertIn(b'root /opt/cloudpanel-releases/site/release;',current[0])
        self.assertIn(b'ssl_certificate /new.crt;',current[0])
        self.assertNotIn(b'/old.crt',current[0])
        self.assertIn(['--privateKey=/protected/leaf.key'],[[x] for x in commands[0]])

    def test_failed_renewal_restores_previous_certificate_and_keeps_retry_generation(self):
        m=example();m['generation']=2;fp='a'*64
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp);journal=base/(m['id']+'.json')
            state={'manifest':{k:v for k,v in m.items() if k!='generation'},'generation':2,'stage':'certificate_generated','fingerprint':fp}
            journal.write_text(json.dumps(state));saved=[]
            def read(path,*a,**kw):
                if path==journal:return journal.read_bytes()
                return b'file-path-options-reviewed-v1'
            def save(path,data,*a,**kw):
                if path==journal:journal.write_text(data);saved.append(json.loads(data)['stage'])
            with patch.object(h,'BASE',base),patch.object(h,'manifest',return_value=m),patch.object(h,'read',side_effect=read),patch.object(h,'trusted'),patch.object(h,'verify_site',return_value='/'),patch.object(h,'PowerDNS'),patch.object(h,'reconcile_dns'),patch.object(h,'certificate',return_value=(base/'leaf.crt',base/'leaf.key',fp)),patch.object(h,'served_fingerprint',side_effect=[ssl.SSLError('old generation'),fp]+['b'*64]*30),patch.object(h,'time'),patch.object(h,'snapshot_certificate'),patch.object(h,'install_certificate'),patch.object(h,'imported_key'),patch.object(h,'restore_certificate') as restore,patch.object(h,'atomic',side_effect=save):
                with self.assertRaises(RuntimeError):h.configure(m['id'])
            restore.assert_called_once()
            self.assertIn('rollback_pending',saved)
            self.assertEqual(json.loads(journal.read_text())['stage'],'certificate_generated')
            self.assertEqual(json.loads(journal.read_text())['generation'],2)

    def test_stale_activation_snapshot_refused_before_cli(self):
        m=example()
        with patch.object(h,'read',return_value=json.dumps({'site':m['id'],'active_release':str(uuid4())}).encode()),patch.object(h,'activation_identity',return_value={'site':m['id'],'active_release':str(uuid4())}),patch.object(h,'command') as command:
            with self.assertRaises(RuntimeError):h.restore_certificate(m,Path('/protected/generation'))
            command.assert_not_called()

    def test_imported_key_paths_are_exact_domain_managed_paths(self):
        m=example()
        text=('ssl_certificate_key /etc/nginx/ssl-certificates/app.test.key;\nssl_certificate /etc/nginx/ssl-certificates/app.test.crt;').encode()
        with patch.object(h,'trusted'),patch.object(h.os.path,'lexists',return_value=True):
            self.assertEqual(h.tls_paths(m,text)[0],Path('/etc/nginx/ssl-certificates/app.test.key'))
            for bad in [text.replace(b'app.test.key',b'other.test.key'),text.replace(b'/etc/nginx/ssl-certificates/app.test.key',b'/home/tenant/private.key')]:
                with self.assertRaises(RuntimeError):h.tls_paths(m,bad)

    def test_owned_partial_current_pair_does_not_block_snapshot_reinstall(self):
        from contextlib import nullcontext
        m=example();directory=Path('/protected/g2');identity={'site':m['id'],'active_release':str(uuid4())}
        def read(path,*args,**kwargs):
            if str(path).endswith('previous.json'):return json.dumps(identity).encode()
            if str(path).endswith('previous.vhost'):return b'owned old vhost'
            return b'protected saved pair'
        tcp=unittest.mock.MagicMock();context=unittest.mock.MagicMock();tls=context.wrap_socket.return_value.__enter__.return_value;tls.getpeercert.return_value=b'oldcert'
        expected=__import__('hashlib').sha256(b'oldcert').hexdigest()
        with patch.object(h,'read',side_effect=read),patch.object(h,'activation_identity',return_value=identity),patch.object(h,'tls_paths',return_value=(Path('/etc/nginx/ssl-certificates/app.test.key'),Path('/etc/nginx/ssl-certificates/app.test.crt'))),patch.object(h,'command',return_value=b'public-key'),patch.object(h,'atomic'),patch.object(h,'private_ssl_directory',return_value=nullcontext()),patch.object(h,'harden_imported_key') as harden,patch.object(h,'_install_certificate') as reinstall,patch.object(h,'imported_key'),patch.object(h,'verify_site'),patch.object(h,'fingerprint',return_value=expected),patch.object(h.ssl,'SSLContext',return_value=context),patch.object(h.socket,'create_connection',return_value=tcp):
            h.restore_certificate(m,directory)
        reinstall.assert_called_once_with(m,directory/'previous.crt',directory/'previous.key')
        self.assertEqual(harden.call_count,2)
        self.assertTrue(all(call.kwargs=={'allow_missing':True,'reseal':True} for call in harden.call_args_list))

    def test_atomic_key_reseal_keeps_old_held_fd_on_old_inode(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);root.chmod(0o700);key=root/'managed.key';cert=root/'managed.crt'
            key.write_bytes(b'old-key');key.chmod(0o644);cert.write_bytes(b'old-cert')
            old_fd=os.open(key,os.O_RDONLY);old_inode=os.fstat(old_fd).st_ino
            original_fstat=os.fstat
            def root_stat(fd):return fake_root_stat(original_fstat(fd))
            try:
                with patch.object(h,'tls_paths',return_value=(key,cert)),patch.object(h,'read',side_effect=lambda p,*a,**kw:Path(p).read_bytes() if Path(p) in {key,cert} else b'owned-vhost'),patch.object(h,'trusted'),patch.object(h.os,'fstat',side_effect=root_stat):
                    h.harden_imported_key(example(),reseal=True)
                self.assertNotEqual(key.stat().st_ino,old_inode)
                self.assertEqual(key.stat().st_mode&0o777,0o600)
                # Simulate an importer that truncates/overwrites its destination.
                key.write_bytes(b'new-private-key')
                self.assertEqual(os.read(old_fd,100),b'old-key')
                self.assertEqual(key.read_bytes(),b'new-private-key')
            finally:os.close(old_fd)

    def test_setup_persistent_mask_claim_resumes_reboot_and_refuses_unmanaged(self):
        script=(SOURCE.parents[1]/'ops/setup-local-network.sh').read_text()
        self.assertIn('systemctl mask pdns.service',script)
        self.assertNotIn('mask --runtime',script)
        source=script.split("python3 - <<'PREFLIGHT'\n",1)[1].split('\nPREFLIGHT',1)[0]
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve();claim=root/'claim';marker=root/'marker';overrides=root/'overrides'
            source=source.replace('/etc/cloudpanel-local-network-install.claim',str(claim)).replace('/etc/cloudpanel-local-network/managed-v1',str(marker)).replace('/etc/systemd/system/pdns.service.d',str(overrides))
            original=Path.lstat
            def fake_stat(path):return fake_root_stat(original(path),clear_write=path not in {claim,marker})
            state=['disabled'];installed=[False]
            def run(args,**kwargs):return types.SimpleNamespace(stdout=state[0] if args[0]=='systemctl' else ('installed' if installed[0] else ''))
            with patch.object(Path,'lstat',fake_stat),patch.object(subprocess,'run',side_effect=run):
                exec(source,{})
                self.assertEqual(claim.read_text(),'private-pdns-install-v1\n')
                # Persistent claim + persistent mask remain after reboot, even if
                # apt installed pdns before writing the private managed marker.
                state[0]='masked';installed[0]=True;exec(source,{})
                claim.unlink()
                with self.assertRaises(RuntimeError):exec(source,{})
                state[0]='disabled'
                with self.assertRaises(RuntimeError):exec(source,{})
                installed[0]=False;overrides.mkdir();(overrides/'foreign.conf').write_text('foreign')
                with self.assertRaises(RuntimeError):exec(source,{})

    def test_failed_tls_does_not_return_ready_or_delete_prior_generation(self):
        m=example()
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp);old=base/'old.key';old.write_bytes(b'previous protected generation')
            with patch.object(h,'manifest',return_value=m),patch.object(h,'verify_site'),patch.object(h,'read',return_value=b'file-path-options-reviewed-v1'),patch.object(h,'trusted'),patch.object(h,'atomic'),patch.object(h,'reconcile_dns',side_effect=RuntimeError('API down')),patch.object(h,'PowerDNS'),patch.object(h,'BASE',base):
                with self.assertRaises(RuntimeError):h.configure(m['id'])
            self.assertEqual(old.read_bytes(),b'previous protected generation')


class RealCertificateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.openssl=next((x for x in ['/opt/homebrew/opt/openssl@3/bin/openssl','/usr/bin/openssl'] if Path(x).exists() and subprocess.run([x,'version'],capture_output=True).stdout.startswith(b'OpenSSL 3')),None)
        if not cls.openssl:raise unittest.SkipTest('OpenSSL 3 not available')

    def test_real_leaf_key_hostname_ca_and_idempotent_generation(self):
        m=example()
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);ca=root/'ca';ca.mkdir(mode=0o700)
            def run(args,timeout=30):
                args=[self.openssl if x=='/usr/bin/openssl' else x for x in args]
                p=subprocess.run(args,capture_output=True,timeout=timeout)
                if p.returncode:raise RuntimeError('OpenSSL failed')
                return p.stdout
            for stem in ['ca','wrong']:
                (ca/(stem+'.key')).write_bytes(run(['/usr/bin/openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048']))
                (ca/(stem+'.crt')).write_bytes(run(['/usr/bin/openssl','req','-new','-x509','-key',str(ca/(stem+'.key')),'-days','2','-subj','/CN='+stem,'-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign']))
            # Guard semantics are exercised separately; these temp paths belong to
            # the test user rather than root and do not use production locations.
            with patch.object(h,'trusted',side_effect=lambda p,*a,**kw:Path(p)),patch.object(h,'read',side_effect=lambda p,*a,**kw:Path(p).read_bytes()),patch.object(h,'CA',ca),patch.object(h,'command',side_effect=run):
                leaf,key,fp=h.certificate(m,root/'generation')
                self.assertEqual(h.certificate(m,root/'generation')[2],fp)
            self.assertEqual(key.stat().st_mode&0o777,0o600)
            self.assertEqual((root/'generation').stat().st_mode&0o777,0o700)
            run(['/usr/bin/openssl','verify','-CAfile',str(ca/'ca.crt'),'-verify_hostname','app.test',str(leaf)])
            for cafile,hostname in [(ca/'wrong.crt','app.test'),(ca/'ca.crt','wrong.test')]:
                with self.assertRaises(RuntimeError):run(['/usr/bin/openssl','verify','-CAfile',str(cafile),'-verify_hostname',hostname,str(leaf)])


if __name__=='__main__':unittest.main()
