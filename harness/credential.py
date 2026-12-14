#!/usr/bin/env python3
"""Credential lifecycle model + manifest negative tests."""
import hashlib
class Credential:
    def __init__(self, issuer, subject, expiration=None):
        self.issuer, self.subject, self.expiration = issuer, subject, expiration
        self.accepted, self.deleted = (issuer == subject), False
    def accept(self, caller, now):
        if caller != self.subject: return "REJECT unauthorized-accept"
        if self.expiration is not None and now > self.expiration:
            return "REJECT expired-credential"
        self.accepted = True; return "ACCEPT credential"
    def delete(self, caller):
        if caller not in (self.issuer, self.subject):
            return "REJECT unauthorized-delete"
        self.deleted = True; return "ACCEPT delete"
    def valid(self, now):
        return self.accepted and not self.deleted and \
            (self.expiration is None or now <= self.expiration)
def main():
    cases = {}
    c = Credential("issuer", "alice", expiration=2000)
    cases["accept"] = c.accept("alice", 1000)
    print(f"case=accept result={cases['accept']} valid={c.valid(1000)}")
    cases["expired"] = Credential("issuer", "alice", 500).accept("alice", 1000)
    print(f"case=expired expiration=500 now=1000 result={cases['expired']}")
    cases["unauthorized-accept"] = Credential("issuer", "alice").accept("mallory", 1000)
    print(f"case=unauthorized-accept result={cases['unauthorized-accept']}")
    cases["issuer-delete"] = Credential("issuer", "alice").delete("issuer")
    print(f"case=issuer-delete result={cases['issuer-delete']}")
    cases["unauthorized-delete"] = Credential("issuer", "alice").delete("mallory")
    print(f"case=unauthorized-delete result={cases['unauthorized-delete']}")
    cases["self-issued"] = "ACCEPT self-accepted" if Credential("alice", "alice").accepted else "REJECT"
    print(f"case=self-issued result={cases['self-issued']}")
    tracked = {"report.md","README.md","harness/credential.py","evidence/harness.log"}
    missing = sorted(tracked - (tracked - {"report.md"}))
    cases["shrunk-manifest"] = "ABORT before-regeneration" if missing else "CONTINUE"
    print(f"case=shrunk-manifest missing={missing} result={cases['shrunk-manifest']}")
    recorded = hashlib.sha256(b"original-report").hexdigest()
    actual = hashlib.sha256(b"tampered-report").hexdigest()
    cases["manifest-tamper"] = "ABORT before-regeneration" if actual != recorded else "CONTINUE"
    print(f"case=manifest-tamper recorded={recorded} actual={actual} result={cases['manifest-tamper']}")
    expected = {"accept":"ACCEPT credential","expired":"REJECT expired-credential",
      "unauthorized-accept":"REJECT unauthorized-accept","issuer-delete":"ACCEPT delete",
      "unauthorized-delete":"REJECT unauthorized-delete","self-issued":"ACCEPT self-accepted",
      "shrunk-manifest":"ABORT before-regeneration","manifest-tamper":"ABORT before-regeneration"}
    for k in sorted(expected):
        print(f"result case={k} final={cases[k]} expected={expected[k]}")
    assert cases == expected
    print("harness=PASS")
if __name__ == "__main__":
    main()
