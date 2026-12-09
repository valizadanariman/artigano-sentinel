"""Original Sentinel detection examples; tune against your environment."""
def rule(id,title,source,level,field,value,tag,description):
    return dict(id=id,title=title,source=source,level=level,tags=[tag] if tag else [],description=description,detection={'selection':{field:value},'condition':'selection'})
BUILTINS=[
 rule('SNT-001','Windows failed sign-in','windows','medium','event_id','4625','attack.t1110','Failed sign-in; may be legitimate. One event is not proof of brute force.'),
 rule('SNT-002','Encoded PowerShell command','windows','high','CommandLine|contains',['-encodedcommand',' -enc '],'attack.t1059.001','Review process ancestry and command context.'),
 rule('SNT-003','Audit log cleared','windows','high','event_id','1102','attack.t1070.001','Security log cleared; validate maintenance.'),
 rule('SNT-004','New service installed','windows','medium','event_id','7045','attack.t1543.003','Review service installation context.'),
 rule('SNT-005','SSH authentication failure','syslog','medium','message|contains',['Failed password','authentication failure'],'attack.t1110','Review authentication failures in context.'),
 rule('SNT-006','Privileged command denied','syslog','medium','message|contains','NOT in sudoers','attack.t1548.003','Review attempted privileged access.'),
 rule('SNT-007','Suricata priority-one alert','suricata','high','alert.severity',1,None,'Sensor priority one alert; validate the signature.'),
 rule('SNT-008','Suricata alert event','suricata','medium','event_type','alert',None,'Sensor alert, not independently verified.'),
 rule('SNT-009','Zeek DNS NXDOMAIN','zeek','low','rcode_name','NXDOMAIN',None,'Failed DNS lookup; investigate only in context.'),
 rule('SNT-010','Windows new local user','windows','medium','event_id','4720','attack.t1136.001','Confirm account creation is authorized.'),
]
# Require both PowerShell context and encoded flag; match powershell or pwsh.
BUILTINS[1]['detection']={'shell':{'CommandLine|contains':['powershell','pwsh']},'encoded':{'CommandLine|contains':['-encodedcommand',' -enc ']},'condition':'shell and encoded'}
TECHNIQUES={'T1110':'Brute Force','T1059.001':'PowerShell','T1070.001':'Clear Windows Event Logs','T1543.003':'Windows Service','T1548.003':'Sudo and Sudo Caching','T1136.001':'Local Account'}
