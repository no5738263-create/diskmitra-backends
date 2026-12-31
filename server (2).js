const http = require('http'), https = require('https'), dns = require('dns'), net = require('net');
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const { pipeline } = require('stream');

const PORT = process.env.PORT || 3000;
const db = require('./db');
const DAYS = Number(process.env.LINK_DAYS) || 30;
const OWN = ['diskmitra.com', 'www.diskmitra.com'];
if (process.env.SITE_URL) OWN.push(new URL(process.env.SITE_URL).host);
const PREVIEW = /^(image\/(jpeg|png|gif|webp)|video\/(mp4|webm)|audio\/(mpeg|mp4|ogg))$/;

class Fail extends Error { constructor(m, status = 400) { super(m); this.status = status; } }

// Block private and internal addresses (SSRF protection)
const blocked = new net.BlockList();
for (const [ip, bits] of [['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],['169.254.0.0',16],
  ['172.16.0.0',12],['192.0.0.0',24],['192.168.0.0',16],['198.18.0.0',15],['224.0.0.0',3]]) blocked.addSubnet(ip, bits);
const global6 = new net.BlockList(); global6.addSubnet('2000::', 3, 'ipv6');
const special6 = new net.BlockList(); special6.addSubnet('2001::', 23, 'ipv6'); special6.addSubnet('2002::', 16, 'ipv6');
const isPublic = ip => net.isIPv4(ip) ? !blocked.check(ip)
  : global6.check(ip, 'ipv6') && !special6.check(ip, 'ipv6');

function safeLookup(host, opts, cb) {
  dns.lookup(host, { all: true }, (err, list) => {
    if (err) return cb(new Fail('That website address could not be found.'));
    if (!list.every(a => isPublic(a.address))) return cb(new Fail('This address is not allowed.'));
    opts.all ? cb(null, list) : cb(null, list[0].address, list[0].family);
  });
}

// Providers: add new ones here. First match wins.
const providers = [
  { name: 'Dropbox', match: u => ['dropbox.com', 'www.dropbox.com'].includes(u.hostname), resolve: u => { u.searchParams.set('dl', '1'); return u; } },
  { name: 'Direct link', match: () => true, resolve: u => u }
];

function parse(raw) {
  let u;
  try { u = new URL(raw); } catch { throw new Fail('Enter a full link starting with https://'); }
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (!['http:', 'https:'].includes(u.protocol) || u.port || u.username || u.password || (net.isIP(host) && !isPublic(host)))
    throw new Fail('This link is not allowed.');
  return u;
}

function open(raw, range, hops = 0) {
  return new Promise((resolve, reject) => {
    const u = parse(raw);
    const req = (u.protocol === 'https:' ? https : http).get(u, {
      lookup: safeLookup, agent: false, timeout: 15000,
      headers: { 'user-agent': 'DISKMITRA/1.0', 'accept-encoding': 'identity', ...(range && { range }) }
    }, res => {
      const code = res.statusCode;
      if (code >= 300 && code < 400 && res.headers.location) {
        res.destroy();
        if (hops >= 5) return reject(new Fail('Too many redirects.'));
        try { return resolve(open(new URL(res.headers.location, u).href, range, hops + 1)); } catch (e) { return reject(e); }
      }
      if (code !== 200 && !(range && code === 206)) {
        res.destroy();
        return reject(new Fail([401, 403].includes(code) ? 'This file is private or the link has expired.'
          : [404, 410].includes(code) ? 'File not found. The link may have expired.'
          : code === 429 ? 'The provider’s download limit was reached. Try again later.'
          : 'The provider returned error ' + code + '.'));
      }
      if ((res.headers['content-type'] || '').startsWith('text/html')) {
        res.destroy();
        return reject(new Fail('This is a web page, not a direct file link. This provider is not supported yet.'));
      }
      resolve({ res, url: u });
    });
    req.on('timeout', () => req.destroy(new Fail('The provider took too long to respond.')));
    req.on('error', e => reject(e instanceof Fail ? e : new Fail('Could not connect to that link.')));
  });
}

function fileName(res, url) {
  const cd = res.headers['content-disposition'] || '';
  let n = (cd.match(/filename\*=UTF-8''([^;]+)/i) || cd.match(/filename="?([^";]+)/i) || [])[1]
    || url.pathname.split('/').pop() || 'download';
  try { n = decodeURIComponent(n); } catch {}
  return n.toWellFormed().replace(/[\x00-\x1f\/\\]/g, '_').slice(0, 180);
}

// The ID if this is one of our own share links, otherwise null
function shareId(link, host) {
  try {
    const u = new URL(link);
    if (u.host !== host && !OWN.includes(u.host)) return null;
    return (u.pathname.match(/^\/v\/([\w-]{4,32})\/?$/) || [])[1] || null;
  } catch { return null; }
}

async function record(id) {
  const [f] = await db.query('SELECT * FROM files WHERE id = ?', [id]);
  if (!f) throw new Fail('File not found. Check the share link.', 404);
  if (Date.now() > f.expires) throw new Fail('This share link has expired.', 410);
  return f;
}

async function describe(id) {
  const f = await record(id);
  (await open(f.source)).res.destroy(); // confirm the source is still there
  return { id, name: f.name, size: f.size, type: f.type, provider: f.provider, preview: PREVIEW.test(f.type) };
}

const page = res => {
  res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
  fs.createReadStream(path.join(__dirname, 'public', 'index.html')).pipe(res);
};

const hits = new Map();
setInterval(() => hits.clear(), 60000).unref();
function limit(req) {
  const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0];
  hits.set(ip, (hits.get(ip) || 0) + 1);
  if (hits.get(ip) > 30) throw new Fail('Too many requests. Wait a minute.');
}

const send = (res, code, body) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };

http.createServer(async (req, res) => {
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('referrer-policy', 'no-referrer');
  res.setHeader('x-frame-options', 'DENY');
  try {
    const u = new URL(req.url, 'http://localhost');
    if (req.method === 'GET' && (u.pathname === '/' || u.pathname.startsWith('/v/'))) return page(res);
    if (u.pathname === '/api/health') return send(res, 200, { ok: true });
    if (req.method === 'POST' && u.pathname === '/api/info') {
      limit(req);
      let body = '';
      for await (const chunk of req) { body += chunk; if (body.length > 4096) throw new Fail('Link is too long.'); }
      let link;
      try { link = String(JSON.parse(body).url).trim(); } catch { throw new Fail('Invalid request.'); }
      const own = shareId(link, req.headers.host);
      if (own) return send(res, 200, await describe(own));
      const start = parse(link);
      if (OWN.includes(start.host)) throw new Fail('That is not a valid share link.');
      const provider = providers.find(p => p.match(start));
      const { res: file, url } = await open(provider.resolve(start).href);
      file.destroy();
      const type = (file.headers['content-type'] || 'application/octet-stream').split(';')[0];
      const id = crypto.randomBytes(6).toString('base64url');
      await db.query('INSERT INTO files VALUES (?, ?, ?, ?, ?, ?, ?)', [id, url.href, fileName(file, url),
        Number(file.headers['content-length']) || null, type, provider.name, Date.now() + DAYS * 864e5]);
      return send(res, 200, await describe(id));
    }
    const [, kind, id] = u.pathname.match(/^\/api\/(share|download)\/([\w-]{4,32})$/) || [];
    if (req.method === 'GET' && kind === 'share') { limit(req); return send(res, 200, await describe(id)); }
    if (req.method === 'GET' && kind === 'download') {
      const f = await record(id);
      const range = req.headers.range;
      if (!range) limit(req);
      const { res: file } = await open(f.source, range);
      if (file.statusCode === 200 && f.size && Number(file.headers['content-length']) !== f.size) {
        file.destroy();
        throw new Fail('The original file has changed or is unavailable.', 410);
      }
      const inline = u.searchParams.has('inline') && PREVIEW.test(f.type);
      const head = { 'content-type': inline ? f.type : 'application/octet-stream',
        'content-disposition': `${inline ? 'inline' : 'attachment'}; filename*=UTF-8''${encodeURIComponent(f.name).replace(/['()*]/g, c => '%' + c.charCodeAt(0).toString(16))}` };
      for (const h of ['content-length', 'content-encoding', 'content-range', 'accept-ranges'])
        if (file.headers[h]) head[h] = file.headers[h];
      res.writeHead(file.statusCode, head);
      return pipeline(file, res, () => {});
    }
    send(res, 404, { error: 'Page not found.' });
  } catch (e) {
    if (!(e instanceof Fail)) console.error(e);
    send(res, e.status || 500, { error: e instanceof Fail ? e.message : 'Something went wrong. Try again.' });
  }
}).listen(PORT, () => console.log('DISKMITRA running on port ' + PORT));
