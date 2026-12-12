// Test-only: mimics the D1 binding (prepare/bind/first/run/all) on node:sqlite so the
// real src/*.js code can be exercised locally with zero changes. Never ships.
import { DatabaseSync } from "node:sqlite";

export function makeMockD1(dbPath = ":memory:") {
  const db = new DatabaseSync(dbPath);
  return {
    _raw: db,
    prepare(sql) {
      return {
        _sql: sql,
        _params: [],
        bind(...params) { this._params = params; return this; },
        async first() { return db.prepare(this._sql).get(...this._params) || null; },
        async run() {
          const r = db.prepare(this._sql).run(...this._params);
          return { success: true, meta: { changes: Number(r.changes), last_row_id: Number(r.lastInsertRowid) } };
        },
        async all() { return { results: db.prepare(this._sql).all(...this._params) }; },
      };
    },
  };
}
