import unittest,json,tempfile,threading,urllib.request,urllib.error,re
from pathlib import Path
from sentinel.engine import Store,parse,compile_rule,normalize
from sentinel.rules import BUILTINS
from sentinel.server import make_server,rule_text

class EngineTests(unittest.TestCase):
    def setUp(self): self.s=Store(':memory:',BUILTINS)
    def tearDown(self): self.s.db.close()
    def test_windows_detection_and_dedupe(self):
        rows,bad=parse('[{"EventID":4625,"Computer":"lab"}]','json'); self.assertEqual(rows[0]['source'],'windows'); self.assertEqual(self.s.ingest(rows,bad)['alerts'],1); self.assertEqual(self.s.ingest(rows,bad)['duplicates'],1)
    def test_json_lines_reject(self):
        rows,bad=parse('{"event_type":"alert","alert":{"severity":1}}\nnot-json\n42','json'); self.assertEqual(bad,[2,3]); self.assertEqual(self.s.ingest(rows,bad)['alerts'],2)
    def test_csv(self):
        rows,_=parse('EventID,Computer\n1102,host\n','csv'); self.assertEqual(self.s.ingest(rows)['alerts'],1)
    def test_syslog(self):
        rows,_=parse('Dec  9 10:11:00 lab sshd: Failed password for demo from 192.0.2.3 port 22','syslog'); self.assertEqual(rows[0]['src_ip'],'192.0.2.3'); self.assertEqual(self.s.ingest(rows)['alerts'],1)
    def test_zeek(self):
        rows,_=parse('#separator \\x09\n#fields\tts\tuid\tid.orig_h\trcode_name\n1796790000\tX\t192.0.2.4\tNXDOMAIN','zeek'); self.assertEqual(rows[0]['source'],'zeek'); self.assertEqual(self.s.ingest(rows)['alerts'],1)
    def test_windows_xml(self):
        rows,_=parse('<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4720</EventID><Computer>LAB</Computer><TimeCreated SystemTime="2026-12-09T00:00:00Z"/></System><EventData><Data Name="TargetUserName">demo</Data></EventData></Event></Events>','xml'); self.assertEqual(rows[0]['host'],'LAB'); self.assertEqual(self.s.ingest(rows)['alerts'],1)
        with self.assertRaises(ValueError): parse('<!DOCTYPE x [<!ENTITY x "y">]><Event/>','xml')
    def test_rule_condition(self):
        r={'id':'TEST','title':'Test','detection':{'a':{'message|contains|all':['foo','bar']},'b':{'host':'test'},'c':{'message|startswith':'ignore'},'condition':'(a or b) and not c'}}; f=compile_rule(r); self.assertTrue(f(normalize({'message':'FOO bar'}))); self.assertFalse(f(normalize({'message':'ignore foo bar'}))); self.assertTrue(f(normalize({'host':'test'}))); self.assertFalse(f(normalize({'message':'foo'})))
    def test_reject_unsupported(self):
        for field,value,condition in [('message|re','x','a'),('message','*x','a'),('message','x','1 of them')]:
            with self.assertRaises(ValueError): compile_rule({'id':'X','title':'x','detection':{'a':{field:value},'condition':condition}})
    def test_rescan_and_toggle(self):
        self.s.toggle('SNT-001',False); self.s.ingest(parse('{"EventID":4625}','json')[0]); self.assertEqual(self.s.summary()['alerts'],0); self.s.toggle('SNT-001',True); self.assertEqual(self.s.rescan(),1); self.assertEqual(self.s.rescan(),0)
    def test_triage_incident_report_reset(self):
        self.s.ingest(parse('{"EventID":4625}','json')[0]); aid=self.s.alerts()['items'][0]['id']; self.s.alert_update(aid,'investigating','review'); iid=self.s.incident('Lab','high','notes',[aid]); self.s.incident_update(iid,'resolved','done'); self.assertEqual(self.s.report()['incidents'][0]['status'],'resolved'); self.assertEqual(self.s.incidents()[0]['alert_ids'],str(aid)); self.s.reset(); self.assertEqual(self.s.summary()['events'],0); self.assertEqual(len(self.s.rules()),10)
    def test_hunt_literal(self):
        self.s.ingest(parse('[{"message":"literal %_ test"},{"message":"other"}]','json')[0]); self.assertEqual(self.s.events('%_')['total'],1); self.assertEqual(self.s.events("' OR 1=1")['total'],0)
    def test_yaml(self):
        try: import yaml
        except ImportError: self.skipTest('PyYAML optional')
        self.assertEqual(rule_text('id: X\ntitle: X')['id'],'X')
        with self.assertRaises(ValueError): rule_text('a: &a [x]\nb: *a')
    def test_demo(self):
        for f,fmt,src in [('windows.json','json','windows'),('syslog.log','syslog','syslog'),('suricata.jsonl','json','suricata'),('zeek.log','zeek','zeek')]: self.s.ingest(*parse((Path(__file__).resolve().parents[1]/'samples'/f).read_text(),fmt,src))
        self.assertEqual(self.s.summary()['events'],216); self.assertEqual(self.s.summary()['alerts'],33)
    def test_persistence(self):
        with tempfile.TemporaryDirectory() as t:
            path=str(Path(t)/'db'); s=Store(path,BUILTINS); s.ingest(parse('{"EventID":4625}','json')[0]); s.db.close(); s=Store(path,BUILTINS); self.assertEqual(s.summary()['alerts'],1); s.db.close()

class ApiTests(unittest.TestCase):
    def setUp(self):
        self.store=Store(':memory:',BUILTINS); self.s,self.token=make_server(self.store); self.t=threading.Thread(target=self.s.serve_forever,daemon=True); self.t.start(); self.url=f'http://127.0.0.1:{self.s.server_port}'
    def tearDown(self): self.s.shutdown(); self.s.server_close(); self.t.join(); self.store.db.close()
    def req(self,path,body=None,headers=None):
        h={'X-Sentinel-Token':self.token}; h.update(headers or {}); data=None
        if body is not None: h['Content-Type']='application/json'; data=json.dumps(body).encode()
        with urllib.request.urlopen(urllib.request.Request(self.url+path,data=data,headers=h)) as r: return json.loads(r.read())
    def test_security(self):
        for headers in [{'X-Sentinel-Token':'wrong'},{'Origin':'https://example.test'},{'Host':'example.test'}]:
            with self.assertRaises(urllib.error.HTTPError) as e: self.req('/api/summary',headers=headers)
            self.assertEqual(e.exception.code,403)
        self.assertEqual(self.req('/api/summary')['events'],0)
    def test_api_end_to_end(self):
        self.assertEqual(self.req('/api/demo',{})['imported'],216); self.assertEqual(self.req('/api/demo',{})['duplicates'],216); self.assertEqual(self.req('/api/alerts')['total'],33); self.assertEqual(self.req('/api/events?source=windows')['total'],84)
        with self.assertRaises(urllib.error.HTTPError): self.req('/api/reset',{'confirm':'no'})
        self.req('/api/reset',{'confirm':'RESET'}); self.assertEqual(self.req('/api/summary')['events'],0)
if __name__=='__main__': unittest.main()
