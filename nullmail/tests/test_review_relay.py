"""Symlink safety of the root relay. Temporary directories only; ownership changes are recorded, not applied."""
import json, os, pathlib, stat, sys, tempfile, unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'deploy'))
import review_relay as rr

RID='a'*24

class RelayTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=pathlib.Path(self.tmp.name).resolve()
        self.src=self.root/'nullmail';self.dst=self.root/'morc';self.logfile=self.root/'log/relay.log'
        for base in (self.src,self.dst):
            for sub in ('requests','verdicts','processed'):(base/sub).mkdir(parents=True)
        self.secret=self.root/'secret';self.secret.write_text('TOP-SECRET');self.secret.chmod(0o640)
        self.owned=[]
        for p in (patch.object(rr,'SRC',self.src),patch.object(rr,'DST',self.dst),patch.object(rr,'LOG',self.logfile),patch.object(rr,'TOKEN',self.root/'none'),
                  patch.object(rr,'own',lambda fd,user,mode=0o600:self.owned.append((os.fstat(fd).st_ino,user)))):
            p.start();self.addCleanup(p.stop)
    def request(self,rid=RID):
        (self.src/'requests'/(rid+'.json')).write_text(json.dumps({'request_id':rid,'from':'a@b.test'}));(self.src/'requests'/(rid+'.eml')).write_text('EML')
    def assert_untouched(self):
        st=self.secret.stat()
        self.assertEqual((self.secret.read_text(),stat.S_IMODE(st.st_mode)),('TOP-SECRET',0o640));self.assertNotIn(st.st_ino,[i for i,_ in self.owned])
    def leaked(self):return [p for base in (self.src,self.dst) for p in base.rglob('*') if not p.is_symlink() and p.is_file() and 'TOP-SECRET' in p.read_text()]
    def test_normal_round_trip(self):
        self.request();(self.dst/'verdicts'/(RID+'.json')).write_text('{}');self.assertEqual(rr.main(),0)
        self.assertEqual((self.dst/'requests'/(RID+'.eml')).read_text(),'EML');self.assertTrue((self.dst/'requests'/(RID+'.json')).exists())
        self.assertTrue((self.src/'processed'/(RID+'.json.relayed')).exists());self.assertTrue((self.src/'processed'/(RID+'.eml')).exists())
        self.assertEqual((self.src/'verdicts'/(RID+'.json')).read_text(),'{}');self.assertTrue((self.dst/'processed'/(RID+'.json')).exists())
        self.assertIn(((self.src/'verdicts'/(RID+'.json')).stat().st_ino,'nullmail'),self.owned)
        self.assertEqual(stat.S_IMODE(self.logfile.stat().st_mode),0o600);self.assertEqual(stat.S_IMODE(self.logfile.parent.stat().st_mode),0o700)
    def test_log_is_outside_the_morc_area_and_never_follows_a_symlink(self):
        (self.dst/'relay.log').symlink_to(self.secret);self.logfile.parent.mkdir();self.logfile.symlink_to(self.secret);self.request()
        with patch('sys.stderr'):self.assertEqual(rr.main(),0)
        self.assert_untouched()
    def test_default_log_path_is_not_in_a_queue(self):
        import importlib.util
        spec=importlib.util.spec_from_file_location('fresh_relay',rr.__file__);fresh=importlib.util.module_from_spec(spec);spec.loader.exec_module(fresh)
        self.assertFalse(fresh.LOG.is_relative_to(fresh.DST) or fresh.LOG.is_relative_to(fresh.SRC))
    def test_symlink_hardlink_and_fifo_sources_are_refused_without_blocking_others(self):
        (self.src/'requests'/('0'*24+'.json')).symlink_to(self.secret)
        self.request('1'*24);eml=self.src/'requests'/('1'*24+'.eml');eml.unlink();eml.symlink_to(self.secret)
        (self.dst/'verdicts'/('0'*24+'.json')).symlink_to(self.secret)
        os.link(self.secret,self.dst/'verdicts'/('1'*24+'.json'));os.mkfifo(self.dst/'verdicts'/('2'*24+'.json'))
        self.request();(self.dst/'verdicts'/(RID+'.json')).write_text('{}')
        self.assertEqual(rr.main(),0);self.assert_untouched()
        self.assertEqual([p for p in self.leaked() if p!=self.dst/'verdicts'/('1'*24+'.json')],[])
        self.assertEqual({p.name for p in (self.dst/'requests').iterdir()},{RID+'.json',RID+'.eml'})
        self.assertEqual([p.name for p in (self.src/'verdicts').iterdir()],[RID+'.json'])
    def test_symlinked_destination_is_replaced_not_followed(self):
        self.request();(self.dst/'requests'/(RID+'.json')).symlink_to(self.secret);(self.dst/'requests'/(RID+'.eml')).symlink_to(self.secret)
        (self.dst/'verdicts'/(RID+'.json')).write_text('{}');(self.src/'verdicts'/(RID+'.json')).symlink_to(self.secret)
        rr.main();self.assert_untouched()
        for p in (self.dst/'requests'/(RID+'.json'),self.dst/'requests'/(RID+'.eml'),self.src/'verdicts'/(RID+'.json')):self.assertFalse(p.is_symlink())
    def test_symlinked_directory_is_refused(self):
        self.request();outside=self.root/'outside';outside.mkdir()
        for target in (self.dst/'requests',self.src/'processed'):
            with self.subTest(target.name):
                saved=target.rename(self.root/'saved');target.symlink_to(outside)
                with self.assertRaises(OSError):rr.main()
                self.assertEqual(list(outside.iterdir()),[]);self.assertNotIn(outside.stat().st_ino,[i for i,_ in self.owned])
                target.unlink();saved.rename(target)
    def test_hostile_names_and_json_do_not_stop_the_queue(self):
        (self.src/'requests'/'x\nforged.json').write_text('{}');(self.src/'requests'/('0'*24+'.json')).write_text('['*100000)
        self.request();self.assertEqual(rr.main(),0)
        self.assertTrue((self.dst/'requests'/(RID+'.json')).exists());self.assertNotIn('forged',self.logfile.read_text())

if __name__=='__main__':unittest.main()
