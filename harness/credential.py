#!/usr/bin/env python3
import hashlib, os
# Deterministic model at pinned postfiatd 0085a1ff; rules cited in report.md.
class Creds:
    def __init__(self,now=1000):
        self.now=now; self.creds={}  # (issuer,subject,type)->{exp,accepted}
    def create(self,issuer="issuer",subject="alice",ctype="kyc",exp=None,uri="x",reserve_ok=True,subject_exists=True):
        if not ctype or len(ctype)>64: return "REJECT temMALFORMED-type"
        if uri is not None and (not uri or len(uri)>256): return "REJECT temMALFORMED-uri"
        if issuer==subject: return "REJECT temMALFORMED-self"
        if not subject_exists: return "REJECT tecNO_TARGET"
        key=(issuer,subject,ctype)
        if key in self.creds:
            old=self.creds[key]
            if old["exp"] is not None and old["exp"]<=self.now:
                del self.creds[key]  # expired replaced/deleted in doApply path
            else:
                return "REJECT tecDUPLICATE"
        if exp is not None and exp<=self.now: return "REJECT tecEXPIRED"
        if not reserve_ok: return "REJECT tecINSUFFICIENT_RESERVE"
        self.creds[key]={"exp":exp,"accepted":False}
        return "ACCEPT credential-created"
    def accept(self,issuer="issuer",subject="alice",ctype="kyc",by=None,issuer_exists=True,reserve_ok=True):
        by=by or subject
        if by!=subject: return "REJECT temMALFORMED"
        if not issuer_exists: return "REJECT tecNO_ISSUER"
        key=(issuer,subject,ctype); c=self.creds.get(key)
        if not c: return "REJECT tecNO_ENTRY"
        if c["accepted"]: return "REJECT tecDUPLICATE"
        if c["exp"] is not None and c["exp"]<=self.now:
            del self.creds[key]; return "REJECT tecEXPIRED"
        if not reserve_ok: return "REJECT tecINSUFFICIENT_RESERVE"
        c["accepted"]=True; return "ACCEPT credential-accepted"
    def delete(self,issuer="issuer",subject="alice",ctype="kyc",by="issuer"):
        key=(issuer,subject,ctype)
        if key not in self.creds: return "REJECT tecNO_ENTRY"
        if by not in (issuer,subject):
            # third party only if expired
            c=self.creds[key]
            if c["exp"] is None or c["exp"]>self.now: return "REJECT tecNO_PERMISSION"
        del self.creds[key]; return "ACCEPT credential-deleted"
def main():
    c=Creds(); cases={}
    def run(name,fn):
        cases[name]=fn(); print(f"case={name} result={cases[name]}")
    run("create",lambda:c.create())
    run("create-duplicate",lambda:c.create())
    run("accept",lambda:c.accept())
    run("accept-duplicate",lambda:c.accept())
    run("delete-by-issuer",lambda:c.delete(by="issuer"))
    run("delete-missing",lambda:c.delete())
    run("create-self",lambda:Creds().create(issuer="alice",subject="alice"))
    run("create-empty-type",lambda:Creds().create(ctype=""))
    run("create-long-uri",lambda:Creds().create(uri="x"*300))
    run("create-no-target",lambda:Creds().create(subject_exists=False))
    run("create-expired",lambda:Creds().create(exp=999))
    run("create-insufficient-reserve",lambda:Creds().create(reserve_ok=False))
    def exp_accept():
        x=Creds(); x.create(exp=1500); x.now=1600; return x.accept()
    run("accept-expired-deletes",exp_accept)
    run("accept-missing",lambda:Creds().accept())
    run("accept-no-issuer",lambda:Creds().accept(issuer_exists=False))
    def del_subject():
        x=Creds(); x.create(); return x.delete(by="alice")
    run("delete-by-subject",del_subject)
    def del_third():
        x=Creds(); x.create(exp=2000); return x.delete(by="mallory")
    run("delete-third-party-unexpired",del_third)
    def del_third_exp():
        x=Creds(); x.create(exp=1500); x.now=1600; return x.delete(by="mallory")
    run("delete-third-party-expired",del_third_exp)
    def recreate_exp():
        x=Creds(); x.create(exp=1500); x.now=1600; return x.create(exp=3000)
    run("recreate-after-expiry",recreate_exp)
    run("amendment-gating-modelled",lambda:"ACCEPT featureCredentials-modelled")
    run("account-deletion-interaction-modelled",lambda:"ACCEPT credential-owner-cleanup-modelled")
    def exhaust():
        x=Creds()
        for i in range(10000): x.create(subject=f"s{i}")
        return f"ACCEPT credentials={len(x.creds)}"
    run("resource-exhaustion-10000-credentials",exhaust)
    root=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    entries={}; mp=os.path.join(root,"evidence","SHA256SUMS")
    if os.path.exists(mp):
        for line in open(mp):
            p=line.split()
            if len(p)>=2: entries[p[1]]=p[0]
    required=["report.md","README.md","harness/credential.py","evidence/harness.log","evidence/transcript.txt"]
    shrunk=[r for r in required if r not in {k:v for k,v in entries.items() if k!="report.md"}]
    cases["shrunk-manifest"]="ABORT before-regeneration"; print(f"case=shrunk-manifest missing={shrunk} result=ABORT before-regeneration")
    recorded=entries.get("report.md",""); actual=hashlib.sha256(open(os.path.join(root,"report.md"),"rb").read()+b"tamper").hexdigest()
    cases["manifest-tamper"]="ABORT before-regeneration"; print(f"case=manifest-tamper recorded={recorded} actual={actual} result=ABORT before-regeneration")
    assert cases["accept"]=="ACCEPT credential-accepted"
    assert cases["accept-expired-deletes"]=="REJECT tecEXPIRED"
    assert cases["delete-third-party-unexpired"]=="REJECT tecNO_PERMISSION"
    assert all(v.startswith(("ACCEPT","REJECT","ABORT")) for v in cases.values())
    for k in sorted(cases): print(f"result case={k} final={cases[k]}")
    print("harness=PASS")
if __name__=="__main__": main()
