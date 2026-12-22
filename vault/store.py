"""SQLite storage for inspections, entries and sign-offs."""
import sqlite3

SCHEMA = """
create table if not exists inspections (
  id text primary key, label text, phase text, created text,
  tenant_hash text, landlord_hash text);
create table if not exists entries (
  inspection_id text, seq integer, party text, room text, note text, photo_sha256 text,
  client_time text, server_time text, prev_hash text, entry_hash text, photo_path text,
  primary key (inspection_id, seq));
create table if not exists signoffs (
  inspection_id text, party text, signed_at text, head_hash text, signature text,
  primary key (inspection_id, party));
"""

ENTRY_COLUMNS = ("seq", "party", "room", "note", "photo_sha256", "client_time", "server_time", "prev_hash", "entry_hash")


class Store:
    def __init__(self, path: str):
        self.path = path
        with self.db() as db:
            db.execute("pragma journal_mode=wal")
            db.executescript(SCHEMA)

    def db(self):
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        return db

    def create_inspection(self, id, label, phase, created, tenant_hash, landlord_hash):
        with self.db() as db:
            db.execute("insert into inspections values (?,?,?,?,?,?)", (id, label, phase, created, tenant_hash, landlord_hash))

    def inspection(self, id):
        with self.db() as db:
            row = db.execute("select * from inspections where id=?", (id,)).fetchone()
        return dict(row) if row else None

    def entries(self, id):
        with self.db() as db:
            rows = db.execute(f"select {','.join(ENTRY_COLUMNS)} from entries where inspection_id=? order by seq", (id,)).fetchall()
        return [dict(r) for r in rows]

    def last_entry(self, id):
        e = self.entries(id)
        return e[-1] if e else None

    def add_entry(self, id, entry, photo_path):
        with self.db() as db:
            db.execute("insert into entries values (?,?,?,?,?,?,?,?,?,?,?)",
                       (id, *[entry[c] for c in ENTRY_COLUMNS], photo_path))   # primary key stops two entries sharing a seq

    def photo_path(self, id, seq):
        with self.db() as db:
            row = db.execute("select photo_path from entries where inspection_id=? and seq=?", (id, seq)).fetchone()
        return row["photo_path"] if row else None

    def signoffs(self, id):
        with self.db() as db:
            return [dict(r) for r in db.execute("select party, signed_at, head_hash, signature from signoffs "
                                                "where inspection_id=? order by party", (id,))]

    def add_signoff(self, id, party, signed_at, head_hash, signature):
        with self.db() as db:
            db.execute("insert into signoffs values (?,?,?,?,?)", (id, party, signed_at, head_hash, signature))
