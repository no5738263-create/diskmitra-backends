// Share records. Uses Turso when TURSO_URL is set, otherwise a local SQLite file.
const TURSO = (process.env.TURSO_URL || '').replace(/^libsql:/, 'https:').replace(/\/$/, '');
let local;
if (!TURSO) { const { DatabaseSync } = require('node:sqlite'); local = new DatabaseSync(process.env.DB_PATH || 'diskmitra.db'); }

async function query(sql, args = []) {
  if (local) return local.prepare(sql).all(...args);
  const r = await fetch(TURSO + '/v2/pipeline', {
    method: 'POST', signal: AbortSignal.timeout(10000),
    headers: { authorization: 'Bearer ' + process.env.TURSO_TOKEN, 'content-type': 'application/json' },
    body: JSON.stringify({ requests: [{ type: 'execute', stmt: { sql, args: args.map(v =>
      v === null ? { type: 'null' } : { type: typeof v === 'number' ? 'integer' : 'text', value: String(v) }) } }, { type: 'close' }] })
  });
  const out = (await r.json()).results?.[0];
  if (out?.type !== 'ok') throw new Error('Database query failed');
  const { cols, rows } = out.response.result;
  return rows.map(row => Object.fromEntries(row.map((c, i) =>
    [cols[i].name, c.type === 'null' ? null : c.type === 'integer' ? Number(c.value) : c.value])));
}
let ready;
const setup = () => ready ||= query('CREATE TABLE IF NOT EXISTS files (id TEXT PRIMARY KEY, source TEXT NOT NULL, name TEXT, size INTEGER, type TEXT, provider TEXT, expires INTEGER)').catch(e => { ready = null; throw e; });
module.exports = { query: async (sql, args) => { await setup(); return query(sql, args); } };
