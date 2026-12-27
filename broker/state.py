"""Single-host KVPP authorization state. All mutations use one SQLite writer."""

import re
import secrets
import sqlite3
import time
import uuid
from contextlib import contextmanager

LABEL = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}")
KEY = re.compile(r"https://[a-z0-9-]{3,24}\.vault\.azure\.net/keys/[A-Za-z0-9-]{1,127}/[a-f0-9]{32}")


def label(value):
    if not isinstance(value, str) or not LABEL.fullmatch(value):
        raise ValueError("Expected a short alias")
    return value


class Conflict(Exception):
    pass


class Store:
    def __init__(self, path, clock=time.time):
        self.path, self.clock = path, clock
        with self.tx() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS workers(node TEXT PRIMARY KEY, account TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS catalog(account TEXT, version INTEGER, kid TEXT UNIQUE,
                status TEXT, PRIMARY KEY(account,version));
            CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY, node TEXT, account TEXT,
                version INTEGER, target TEXT, nonce TEXT, expires INTEGER, status TEXT,
                actor TEXT, presence INTEGER DEFAULT 0, verified INTEGER DEFAULT 0,
                UNIQUE(node,nonce));
            CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY, at INTEGER, event TEXT,
                actor TEXT, subject TEXT);
            CREATE TABLE IF NOT EXISTS operator(node TEXT PRIMARY KEY, credential TEXT, pub TEXT,
                counter INTEGER);
            CREATE TABLE IF NOT EXISTS proofs(node TEXT, subject TEXT, challenge TEXT,
                expires INTEGER, PRIMARY KEY(node,subject));
            """)

    @contextmanager
    def tx(self):
        db = sqlite3.connect(self.path, isolation_level=None, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("PRAGMA user_version").fetchone()[0] != 0:
                raise RuntimeError("Unrecognized database")
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='requests'").fetchone():
                self.transition(db, "expired", "clock", "status IN ('pending','approved') AND expires<=?", (int(self.clock()),))
            yield db
            db.commit()
        finally:
            db.close()

    def audit(self, db, event, actor, subject):
        db.execute("INSERT INTO audit(at,event,actor,subject) VALUES(?,?,?,?)",
                   (int(self.clock()), event, actor, subject))

    def transition(self, db, state, actor, condition, args):
        for row in db.execute("UPDATE requests SET status=? WHERE " + condition + " RETURNING id",
                              (state, *args)).fetchall():
            self.audit(db, state, actor, row["id"])
            db.execute("DELETE FROM proofs WHERE subject LIKE ?", (row["id"] + ":%",))

    def assign(self, node, account=None):
        label(node)
        with self.tx() as db:
            if db.execute("SELECT 1 FROM operator WHERE node=?", (node,)).fetchone():
                raise Conflict("Operator device cannot be a worker")
            old = db.execute("SELECT account FROM workers WHERE node=?", (node,)).fetchone()
            if old and old[0] == account:
                return
            self.transition(db, "revoked", "admin", "node=? AND status IN ('pending','approved')", (node,))
            db.execute("DELETE FROM workers WHERE node=?", (node,))
            if account:
                db.execute("INSERT INTO workers VALUES(?,?)", (node, label(account)))
            self.audit(db, "assign" if account else "revoke-worker", "admin", node)

    def credential(self, account, action, kid=None):
        label(account)
        with self.tx() as db:
            old = db.execute("SELECT * FROM catalog WHERE account=? ORDER BY version DESC LIMIT 1",
                             (account,)).fetchone()
            if action == "activate":
                if not isinstance(kid, str) or not KEY.fullmatch(kid):
                    raise ValueError("Expected versioned Key Vault reference")
                if old and old["kid"] == kid and old["status"] == "active":
                    return
                db.execute("UPDATE catalog SET status='retired' WHERE account=?", (account,))
                db.execute("INSERT INTO catalog VALUES(?,?,?,'active')",
                           (account, old["version"] + 1 if old else 1, kid))
            elif old and action in ("suspended", "retired") and old["status"] != "retired":
                db.execute("UPDATE catalog SET status=? WHERE account=? AND version=?",
                           (action, account, old["version"]))
            else:
                raise Conflict("Unknown credential or invalid transition")
            self.transition(db, "revoked", "admin", "account=? AND status IN ('pending','approved')", (account,))
            self.audit(db, action, "admin", account)

    def operator(self, node, enroll=False):
        label(node)
        with self.tx() as db:
            if enroll:
                if db.execute("SELECT 1 FROM workers WHERE node=?", (node,)).fetchone():
                    raise Conflict("Use an independent device")
                db.execute("INSERT INTO operator(node) VALUES(?)", (node,))
            else:
                db.execute("DELETE FROM operator WHERE node=?", (node,))
                db.execute("DELETE FROM proofs WHERE node=?", (node,))
                self.transition(db, "revoked", "admin", "actor=? AND status='approved'", (node,))
            self.audit(db, "enroll-device" if enroll else "revoke-device", "admin", node)

    @staticmethod
    def account(db, node, target):
        # A dry-run decision has no signing or cloud authority.
        if target == "Pilot":
            worker = db.execute("SELECT account FROM workers WHERE node=?", (node,)).fetchone()
            if not worker:
                raise PermissionError()
            return worker["account"], 0
        row = db.execute("""SELECT w.account, c.version FROM workers w JOIN catalog c
            ON c.account=w.account WHERE w.node=? AND c.status='active'""", (node,)).fetchone()
        if not row:
            raise PermissionError()
        return row

    def request(self, node, target, nonce):
        if target not in ("Entra", "Azure", "Defender", "Microsoft365", "Pilot"):
            raise ValueError("Unknown display target")
        nonce = str(uuid.UUID(str(nonce)))
        with self.tx() as db:
            account, version = self.account(db, node, target)
            old = db.execute("SELECT * FROM requests WHERE node=? AND nonce=?", (node, nonce)).fetchone()
            if old:
                if (old["account"], old["version"], old["target"]) != (account, version, target):
                    raise Conflict("Request ID already used")
                return old["id"]
            rid = uuid.uuid4().hex
            db.execute("""INSERT INTO requests(id,node,account,version,target,nonce,expires,status)
                          VALUES(?,?,?,?,?,?,?,'pending')""",
                       (rid, node, account, version, target, nonce, int(self.clock()) + 120))
            self.audit(db, "pending", node, rid)
            return rid

    @staticmethod
    def row(db, rid):
        item = db.execute("SELECT id,node,account,version,target,expires,status,presence,verified FROM requests WHERE id=?", (rid,)).fetchone()
        if not item:
            raise PermissionError()
        return dict(item)

    def get(self, node, rid, cancel=False):
        with self.tx() as db:
            item = self.row(db, rid)
            if node != item["node"]:
                raise PermissionError()
            if cancel:
                if item["status"] not in ("pending", "approved"):
                    raise Conflict()
                self.transition(db, "revoked", node, "id=?", (rid,))
            return self.row(db, rid)

    def dashboard(self):
        with self.tx() as db:
            return {
                "requests": [self.row(db, r[0]) for r in db.execute(
                    "SELECT id FROM requests WHERE status='pending' ORDER BY expires")],
                "workers": [dict(r) for r in db.execute("""SELECT w.node,w.account,
                    coalesce(c.status,'approval-only') AS status FROM workers w LEFT JOIN catalog c
                    ON c.account=w.account AND c.version=(SELECT max(version) FROM catalog WHERE account=w.account)""")],
                "activity": [dict(r) for r in db.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT 100")],
            }

    def confirm(self, node, subject, verifier, response=None):
        """Verification callback owns parsing, origin, RP, signature and UV checks."""
        with self.tx() as db:
            op = db.execute("SELECT * FROM operator WHERE node=?", (node,)).fetchone()
            if not op:
                raise PermissionError()
            enroll = subject == "enroll"
            if enroll != (op["credential"] is None):
                raise Conflict()
            if not enroll:
                rid, decision = subject.split(":")
                item = self.row(db, rid)
                expected = "approved" if decision == "revoked" else "pending"
                if decision not in ("approved", "denied", "revoked") or item["status"] != expected:
                    raise Conflict()
            now = int(self.clock())
            if response is None:
                challenge = secrets.token_hex(32)
                db.execute("INSERT OR REPLACE INTO proofs VALUES(?,?,?,?)", (node, subject, challenge, now+60))
                return verifier(dict(op), bytes.fromhex(challenge), None)
            proof = db.execute("SELECT * FROM proofs WHERE node=? AND subject=?", (node, subject)).fetchone()
            if not proof or proof["expires"] <= now:
                raise Conflict()
            cid, pub, counter = verifier(dict(op), bytes.fromhex(proof["challenge"]), response)
            if self.clock() >= proof["expires"] or (not enroll and self.clock() >= item["expires"]):
                raise Conflict()
            db.execute("DELETE FROM proofs WHERE node=? AND subject=?", (node, subject))
            db.execute("UPDATE operator SET credential=?,pub=?,counter=? WHERE node=?", (cid, pub, counter, node))
            if enroll:
                self.audit(db, "device-confirmed", node, node)
            else:
                db.execute("UPDATE requests SET actor=?,presence=1,verified=1 WHERE id=?", (node, rid))
                self.transition(db, decision, node, "id=?", (rid,))
            return {"status": "enrolled" if enroll else decision}
