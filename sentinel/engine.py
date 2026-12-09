"""Local event normalization and a deliberately limited Sigma-style evaluator."""
import csv, io, json, re, sqlite3, hashlib, threading, html
from datetime import datetime, timezone
from pathlib import Path
import xml.etree.ElementTree as ET

LEVELS = ('informational','low','medium','high','critical')
MAX_EVENTS=20000
MAX_BYTES=8*1024*1024

def now(): return datetime.now(timezone.utc).isoformat(timespec='seconds')
def flat(obj, prefix='', out=None):
    if out is None: out={}
    for k,v in obj.items():
        name=f'{prefix}.{k}' if prefix else str(k)
        if isinstance(v,dict): flat(v,name,out)
        else: out[name]=v
    return out

def normalize(obj, source='generic'):
    if not isinstance(obj,dict): raise ValueError('Every event must be an object')
    f=flat(obj); lower={k.lower():v for k,v in f.items()}
    def pick(*keys, default=''):
        return next((lower[k.lower()] for k in keys if k.lower() in lower and lower[k.lower()] is not None),default)
    ts=pick('timestamp','@timestamp','TimeCreated','System.TimeCreated.SystemTime','ts','time',default=now())
    try:
        ts=datetime.fromtimestamp(float(ts),timezone.utc).isoformat() if isinstance(ts,(float,int)) or re.fullmatch(r'\d+(\.\d+)?',str(ts)) else datetime.fromisoformat(str(ts).replace('Z','+00:00')).isoformat()
    except (ValueError,OverflowError,OSError): ts=str(ts)[:100]
    if source=='auto':
        source='suricata' if 'event_type' in f else 'zeek' if 'uid' in f and ('id.orig_h' in f or 'id.resp_h' in f) else 'windows' if any(k in lower for k in ('eventid','system.eventid')) else 'generic'
    msg=pick('message','Message','alert.signature','query','CommandLine','event_type',default='Structured event')
    return dict(timestamp=str(ts),source=source,host=str(pick('host.name','hostname','Computer','System.Computer','host',default='Unknown')),message=str(msg)[:4000],src_ip=str(pick('src_ip','SourceIp','IpAddress','id.orig_h','source.ip')),event_id=str(pick('EventID','System.EventID','event_id')),fields=f,raw=obj)

def reject_constant(v): raise ValueError('Non-finite JSON number: '+v)

def parse(data, fmt='auto', source='auto'):
    if not isinstance(data,str) or source not in ('auto','generic','windows','syslog','suricata','zeek'): raise ValueError('Invalid input or source')
    if len(data.encode('utf-8'))>MAX_BYTES: raise ValueError('File exceeds 8 MiB limit')
    data=data.lstrip('\ufeff'); stripped=data.strip()
    if not stripped: raise ValueError('Empty file')
    if fmt=='auto': fmt='xml' if stripped.startswith('<') else 'json' if stripped.startswith(('[','{')) else 'zeek' if stripped.startswith('#separator') else 'syslog' if re.match(r'^(?:<\d+>)?\d{4}-\d\d-\d\dT\S+\s+',stripped) else 'csv' if ',' in stripped.splitlines()[0] and not re.match(r'^[A-Z][a-z]{2}\s+\d+\s+\d+:',stripped) else 'syslog'
    bad=[]; rows=[]
    def append(obj):
        if len(rows)>=MAX_EVENTS: raise ValueError('Maximum 20,000 events per import')
        rows.append(normalize(obj,source if source!='auto' else ('windows' if fmt=='xml' else 'zeek' if fmt=='zeek' else 'syslog' if fmt=='syslog' else 'auto')))
    if fmt=='json':
        try: parsed=json.loads(stripped,parse_constant=reject_constant)
        except json.JSONDecodeError:
            for i,line in enumerate(data.splitlines(),1):
                if not line.strip(): continue
                try: obj=json.loads(line,parse_constant=reject_constant)
                except json.JSONDecodeError: bad.append(i); continue
                if not isinstance(obj,dict): bad.append(i); continue
                append(obj)
        else:
            if isinstance(parsed,dict) and isinstance(parsed.get('events'),list): parsed=parsed['events']
            for obj in parsed if isinstance(parsed,list) else [parsed]: append(obj)
    elif fmt=='csv':
        reader=csv.DictReader(io.StringIO(data));
        if not reader.fieldnames or len(reader.fieldnames)<2: raise ValueError('CSV requires a header with at least two columns')
        for row in reader:
            if None in row: raise ValueError('CSV row has extra columns')
            append(row)
    elif fmt=='zeek':
        fields=None; sep='\t'
        for line in data.splitlines():
            if line.startswith('#separator '):
                s=line.split(' ',1)[1]; sep=chr(int(s[2:],16)) if re.fullmatch(r'\\x[0-9a-fA-F]{2}',s) else s
            elif line.startswith('#fields'): fields=line.split(sep)[1:]
            elif line and not line.startswith('#'):
                vals=line.split(sep)
                if not fields or len(vals)!=len(fields): bad.append(len(rows)+len(bad)+1); continue
                append(dict(zip(fields,vals)))
    elif fmt=='xml':
        if re.search(r'<!\s*(DOCTYPE|ENTITY)',data,re.I): raise ValueError('DTD and entities are not supported')
        root=ET.fromstring(data)
        for el in root.iter(): el.tag=el.tag.split('}')[-1]
        events=[root] if root.tag=='Event' else root.findall('.//Event')
        for ev in events:
            row={}; sy=ev.find('System')
            if sy is not None:
                for item in sy: row[item.tag]=item.attrib.get('SystemTime',item.attrib.get('Name',item.text or ''))
            for item in ev.findall('./EventData/Data'): row[item.attrib.get('Name','Data')]=item.text or ''
            append(row)
    elif fmt=='syslog':
        for line in data.splitlines():
            if not line.strip(): continue
            m=re.match(r'^(?:<\d+>)?(\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d)\s+(\S+)\s+(.*)$',line)
            obj={'message':line}
            if m: obj.update(timestamp=m[1],host=m[2],message=m[3])
            ip=re.search(r'\b(?:from|rhost=)\s*((?:\d{1,3}\.){3}\d{1,3})\b',line)
            if ip: obj['src_ip']=ip[1]
            append(obj)
    else: raise ValueError('Unsupported format')
    if not rows: raise ValueError('No valid events found')
    return rows,bad

# The evaluator intentionally rejects unsupported Sigma syntax rather than silently guessing.
def compile_rule(rule):
    if not isinstance(rule,dict): raise ValueError('Rule must be an object')
    for k in ('id','title','detection'):
        if k not in rule: raise ValueError(f'Missing rule {k}')
    if not isinstance(rule['id'],str) or not re.fullmatch(r'[\w.-]{1,100}',rule['id']): raise ValueError('Invalid rule id')
    if not isinstance(rule['title'],str) or not rule['title'].strip() or len(rule['title'])>200: raise ValueError('Invalid rule title')
    if rule.get('level','medium') not in LEVELS: raise ValueError('Unsupported severity')
    if rule.get('source','any') not in ('any','generic','windows','syslog','suricata','zeek'): raise ValueError('Unsupported source')
    if rule.get('logsource') and rule.get('source','any')=='any': raise ValueError('Set explicit Sentinel source for a Sigma logsource')
    if not isinstance(rule.get('tags',[]),list) or not all(isinstance(x,str) for x in rule.get('tags',[])): raise ValueError('Invalid tags')
    d=rule['detection'];
    if not isinstance(d,dict): raise ValueError('Invalid detection')
    condition=d.get('condition');
    if not isinstance(condition,str) or len(condition)>500: raise ValueError('Invalid condition')
    selections={k:v for k,v in d.items() if k!='condition'}
    if not selections or len(selections)>32: raise ValueError('Invalid selection count')
    for k,v in selections.items():
        if not re.fullmatch(r'[A-Za-z_][\w]*',k) or k in ('and','or','not'): raise ValueError('Invalid selection name')
        if not isinstance(v,dict) or not v: raise ValueError('Only mapping selections are supported')
        for field,expected in v.items():
            parts=field.split('|'); mods=parts[1:]
            if not parts[0] or mods not in ([],['contains'],['startswith'],['endswith'],['contains','all']): raise ValueError(f'Unsupported modifier: {field}')
            values=expected if isinstance(expected,list) else [expected]
            if not values or any(not isinstance(x,(str,int,float,bool)) or isinstance(x,str) and any(c in x for c in ('*','?','\\')) for x in values): raise ValueError('Unsupported selection value (wildcards/escapes are not implemented)')
    tokens=re.findall(r'\w+|[()]|\S',condition); i=0
    def atom():
        nonlocal i
        if i>=len(tokens): raise ValueError('Incomplete condition')
        t=tokens[i]; i+=1
        if t=='not': return ('not',atom())
        if t=='(':
            node=expr('or')
            if i>=len(tokens) or tokens[i]!=')': raise ValueError('Unbalanced condition')
            i+=1; return node
        if t not in selections: raise ValueError(f'Unsupported condition token: {t}')
        return ('sel',t)
    def expr(op):
        nonlocal i
        left=expr('and') if op=='or' else atom()
        while i<len(tokens) and tokens[i]==op:
            i+=1; left=(op,left,expr('and') if op=='or' else atom())
        return left
    tree=expr('or')
    if i!=len(tokens): raise ValueError('Unsupported condition syntax')
    def evaluate(event):
        if rule.get('source','any') not in ('any',event['source']): return False
        fields={k.lower():v for k,v in event['fields'].items()}; fields.update({k.lower():v for k,v in event.items() if k not in ('fields','raw') and v!=''})
        def match(sel):
            for field,expected in selections[sel].items():
                name,*mods=field.split('|'); actual=fields.get(name.lower())
                if actual is None: return False
                aa=actual if isinstance(actual,list) else [actual]; ee=expected if isinstance(expected,list) else [expected]
                def one(a,b):
                    a,b=str(a).casefold(),str(b).casefold()
                    return b in a if 'contains' in mods else a.startswith(b) if 'startswith' in mods else a.endswith(b) if 'endswith' in mods else a==b
                checks=[any(one(a,b) for a in aa) for b in ee]
                if not (all(checks) if 'all' in mods else any(checks)): return False
            return True
        def run(n):
            if n[0]=='sel': return match(n[1])
            if n[0]=='not': return not run(n[1])
            return (run(n[1]) and run(n[2])) if n[0]=='and' else (run(n[1]) or run(n[2]))
        return run(tree)
    return evaluate

class Store:
    def __init__(self,path,rules):
        self.lock=threading.RLock(); self.db=sqlite3.connect(path,check_same_thread=False); self.db.row_factory=sqlite3.Row
        self.db.executescript('''PRAGMA foreign_keys=ON; CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, fingerprint TEXT UNIQUE, timestamp TEXT, source TEXT, host TEXT, message TEXT, src_ip TEXT, event_id TEXT, payload TEXT);
        CREATE TABLE IF NOT EXISTS rules(id TEXT PRIMARY KEY, body TEXT, enabled INTEGER DEFAULT 1);
        CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, event_id INTEGER REFERENCES events(id) ON DELETE CASCADE, rule_id TEXT, title TEXT, severity TEXT, tags TEXT, status TEXT DEFAULT 'open', note TEXT DEFAULT '', created TEXT, UNIQUE(event_id,rule_id));
        CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY, title TEXT, severity TEXT, status TEXT DEFAULT 'open', note TEXT, created TEXT, updated TEXT);
        CREATE TABLE IF NOT EXISTS links(incident_id INTEGER REFERENCES incidents(id) ON DELETE CASCADE, alert_id INTEGER REFERENCES alerts(id) ON DELETE CASCADE, PRIMARY KEY(incident_id,alert_id));
        CREATE TABLE IF NOT EXISTS activity(id INTEGER PRIMARY KEY, timestamp TEXT, action TEXT, detail TEXT);''')
        for r in rules: compile_rule(r); self.db.execute('INSERT OR IGNORE INTO rules(id,body) VALUES(?,?)',(r['id'],json.dumps(r)))
        self.db.commit()
    def activity(self,action,detail): self.db.execute('INSERT INTO activity(timestamp,action,detail) VALUES(?,?,?)',(now(),action,detail))
    def rules(self): return [dict(json.loads(r['body']),enabled=bool(r['enabled'])) for r in self.db.execute('SELECT * FROM rules ORDER BY id')]
    def add_rule(self,rule):
        compile_rule(rule)
        with self.lock,self.db:
            if self.db.execute('SELECT 1 FROM rules WHERE id=?',(rule['id'],)).fetchone(): raise ValueError('Rule ID already exists')
            self.db.execute('INSERT INTO rules(id,body) VALUES(?,?)',(rule['id'],json.dumps(rule))); self.activity('Rule added',rule['id'])
    def toggle(self,id,enabled):
        with self.lock,self.db:
            if not self.db.execute('UPDATE rules SET enabled=? WHERE id=?',(int(enabled),id)).rowcount: raise ValueError('Rule not found')
            self.activity('Rule updated',id)
    def evaluators(self): return [(r,compile_rule(r)) for r in self.rules() if r['enabled']]
    def detect(self,eid,e,compiled):
        count=0
        for r,fn in compiled:
            if fn(e): count+=self.db.execute('INSERT OR IGNORE INTO alerts(event_id,rule_id,title,severity,tags,created) VALUES(?,?,?,?,?,?)',(eid,r['id'],r['title'],r.get('level','medium'),json.dumps(r.get('tags',[])),now())).rowcount
        return count
    def ingest(self,rows,bad=None):
        added=alerts=0
        with self.lock,self.db:
            compiled=self.evaluators()
            for e in rows:
                fp=hashlib.sha256(json.dumps([e['source'],e['raw']],sort_keys=True,ensure_ascii=False).encode()).hexdigest()
                cur=self.db.execute('INSERT OR IGNORE INTO events(fingerprint,timestamp,source,host,message,src_ip,event_id,payload) VALUES(?,?,?,?,?,?,?,?)',(fp,e['timestamp'],e['source'],e['host'],e['message'],e['src_ip'],e['event_id'],json.dumps(e,ensure_ascii=False)))
                if cur.rowcount: added+=1; alerts+=self.detect(cur.lastrowid,e,compiled)
            result=dict(imported=added,duplicates=len(rows)-added,alerts=alerts,rejected=len(bad or []),rejected_lines=(bad or [])[:20]); self.activity('Import',json.dumps(result)); return result
    def rescan(self):
        with self.lock,self.db:
            c=self.evaluators(); n=sum(self.detect(r['id'],json.loads(r['payload']),c) for r in self.db.execute('SELECT id,payload FROM events').fetchall()); self.activity('Rescan',f'{n} new alerts'); return n
    def query(self,sql,args=()): return [dict(r) for r in self.db.execute(sql,args)]
    def events(self,q='',source='',offset=0,limit=100):
        where=' WHERE 1=1'; args=[]
        if q: where+=' AND (instr(lower(payload),lower(?))>0)'; args.append(q)
        if source: where+=' AND source=?'; args.append(source)
        total=self.db.execute('SELECT count(*) FROM events'+where,args).fetchone()[0]
        return dict(total=total,items=self.query('SELECT id,timestamp,source,host,message,src_ip,event_id FROM events'+where+' ORDER BY id DESC LIMIT ? OFFSET ?',(*args,limit,offset)))
    def event(self,id):
        r=self.db.execute('SELECT * FROM events WHERE id=?',(id,)).fetchone()
        if not r: raise ValueError('Event not found')
        return dict(id=id,**json.loads(r['payload']))
    def alerts(self,status='',severity='',offset=0,limit=100):
        where=' WHERE 1=1'; args=[]
        if status: where+=' AND a.status=?'; args.append(status)
        if severity: where+=' AND a.severity=?'; args.append(severity)
        return dict(total=self.db.execute('SELECT count(*) FROM alerts a'+where,args).fetchone()[0],items=self.query('SELECT a.*,e.timestamp,e.host,e.source,e.message FROM alerts a JOIN events e ON a.event_id=e.id'+where+' ORDER BY a.id DESC LIMIT ? OFFSET ?',(*args,limit,offset)))
    def alert_update(self,id,status,note):
        if status not in ('open','investigating','resolved','false_positive'): raise ValueError('Invalid status')
        with self.lock,self.db:
            if not self.db.execute('UPDATE alerts SET status=?,note=? WHERE id=?',(status,note[:4000],id)).rowcount: raise ValueError('Alert not found')
            self.activity('Alert updated',f'#{id}: {status}')
    def incident(self,title,severity,note,ids):
        if not title.strip() or severity not in LEVELS or not isinstance(ids,list) or len(ids)>100 or any(type(x)!=int for x in ids): raise ValueError('Invalid incident')
        with self.lock,self.db:
            n=now(); id=self.db.execute('INSERT INTO incidents(title,severity,note,created,updated) VALUES(?,?,?,?,?)',(title[:200],severity,note[:4000],n,n)).lastrowid
            for aid in set(ids): self.db.execute('INSERT INTO links VALUES(?,?)',(id,aid))
            self.activity('Incident created',f'#{id}'); return id
    def incident_update(self,id,status,note):
        if status not in ('open','investigating','resolved'): raise ValueError('Invalid status')
        with self.lock,self.db:
            if not self.db.execute('UPDATE incidents SET status=?,note=?,updated=? WHERE id=?',(status,note[:4000],now(),id)).rowcount: raise ValueError('Incident not found')
            self.activity('Incident updated',f'#{id}: {status}')
    def incidents(self): return self.query('SELECT i.*, (SELECT group_concat(alert_id) FROM links WHERE incident_id=i.id) AS alert_ids FROM incidents i ORDER BY id DESC LIMIT 500')
    def summary(self):
        count=lambda t:self.db.execute('SELECT count(*) FROM '+t).fetchone()[0]
        return dict(events=count('events'),alerts=count('alerts'),open=count("alerts WHERE status IN ('open','investigating')"),critical=count("alerts WHERE severity='critical'"),incidents=count('incidents'),sources=self.query('SELECT source,count(*) AS count FROM events GROUP BY source ORDER BY count DESC'),severity=self.query('SELECT severity,count(*) AS count FROM alerts GROUP BY severity'),timeline=self.query("SELECT substr(timestamp,1,10) AS day,count(*) AS count FROM events WHERE timestamp GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]*' GROUP BY day ORDER BY day DESC LIMIT 14")[::-1],recent=self.alerts(limit=6)['items'],techniques=self.query('SELECT tags FROM alerts'),activity=self.query('SELECT * FROM activity ORDER BY id DESC LIMIT 40'))
    def report(self):
        with self.lock:
            return dict(generated=now(),summary=self.summary(),alerts=self.alerts(limit=5000),incidents=self.incidents(),rules=self.rules())
    def reset(self):
        with self.lock,self.db:
            for t in ('links','incidents','alerts','events','activity'): self.db.execute('DELETE FROM '+t)
            self.activity('Workspace reset','Events, alerts, incidents removed; rules retained')
