// Mimics just enough of the D1 binding's API (env.DB.prepare(...).bind(...).first()/.run())
// so the real src/*.js code can be exercised locally with node:sqlite, with ZERO
// changes to the Worker code. This file is test-only — it never ships.
import { DatabaseSync } from "node:sqlite";

export function makeMockD1(dbPath = ":memory:") {
  const db = new DatabaseSync(dbPath);
  return {
    _raw: db,
    prepare(sql) {
      return {
        _sql: sql,
        _params: [],
        bind(...params) {
          this._params = params;
          return this;
        },
        async first() {
          const stmt = db.prepare(this._sql);
          const row = stmt.get(...this._params);
          return row || null;
        },
        async run() {
          const stmt = db.prepare(this._sql);
          stmt.run(...this._params);
          return { success: true };
        },
        async all() {
          const stmt = db.prepare(this._sql);
          return { results: stmt.all(...this._params) };
        },
      };
    },
  };
}
