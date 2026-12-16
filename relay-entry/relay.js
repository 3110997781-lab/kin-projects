// kin relay entry: VLESS over WebSocket, outbound via URnetwork https proxy.
// Env: PORT, UUID, WS_PATH, ADMIN_SECRET, UR_HOST, UR_PORT (initial target).
// POST /admin/config {ur_host, ur_port} with Bearer ADMIN_SECRET hot-swaps exit.
const http = require('http');
const net = require('net');
const tls = require('tls');
const crypto = require('crypto');

const PORT = process.env.PORT || 10000;
const UUID = (process.env.UUID || '').toLowerCase();
const WS_PATH = process.env.WS_PATH || '/ws';
const ADMIN_SECRET = process.env.ADMIN_SECRET || '';
let urHost = process.env.UR_HOST || '';
let urPort = parseInt(process.env.UR_PORT || '0', 10);

function uuidBytes(u) {
  return Buffer.from(u.replace(/-/g, ''), 'hex');
}
const uuidBuf = UUID ? uuidBytes(UUID) : null;

const server = http.createServer((req, res) => {
  if (req.url === '/healthz') { res.writeHead(200); return res.end('ok'); }
  if (req.url.startsWith('/admin/set')) {
    if (!ADMIN_SECRET || req.headers.authorization !== 'Bearer ' + ADMIN_SECRET) {
      res.writeHead(401); return res.end('unauthorized');
    }
    const u = new URL(req.url, 'http://x');
    urHost = u.searchParams.get('h') || '';
    urPort = parseInt(u.searchParams.get('p') || '0', 10);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, set: !!urHost, ur_port: urPort }));
  }
  if (req.url === '/admin/config') {
    if (!ADMIN_SECRET || req.headers.authorization !== 'Bearer ' + ADMIN_SECRET) {
      res.writeHead(401); return res.end('unauthorized');
    }
    if (req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ur_host_suffix: urHost.split('.').slice(-3).join('.'), ur_port: urPort, set: !!urHost }));
    }
    if (req.method === 'POST') {
      let body = '';
      req.on('data', c => body += c);
      req.on('end', () => {
        try {
          const j = JSON.parse(body);
          urHost = j.ur_host || '';
          urPort = parseInt(j.ur_port || '0', 10);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, set: !!urHost, ur_port: urPort }));
        } catch (e) { res.writeHead(400); res.end('bad json'); }
      });
      return;
    }
  }
  res.writeHead(404); res.end('not found');
});

// ---- minimal WebSocket codec (server side) ----
function wsAccept(req, socket) {
  const key = req.headers['sec-websocket-key'];
  const accept = crypto.createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n' +
    'Connection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n');
}
function wsEncode(payload, opcode = 2) {
  const len = payload.length;
  let head;
  if (len < 126) { head = Buffer.from([0x80 | opcode, len]); }
  else if (len < 65536) { head = Buffer.alloc(4); head[0] = 0x80 | opcode; head[1] = 126; head.writeUInt16BE(len, 2); }
  else { head = Buffer.alloc(10); head[0] = 0x80 | opcode; head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2); }
  return Buffer.concat([head, payload]);
}
class WsParser {
  constructor(onMessage, onClose, socket) {
    this.buf = Buffer.alloc(0); this.onMessage = onMessage;
    this.onClose = onClose; this.socket = socket; this.frags = [];
  }
  push(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    while (true) {
      if (this.buf.length < 2) return;
      const b0 = this.buf[0], b1 = this.buf[1];
      const fin = !!(b0 & 0x80), opcode = b0 & 0x0f, masked = !!(b1 & 0x80);
      let len = b1 & 0x7f, off = 2;
      if (len === 126) { if (this.buf.length < off + 2) return; len = this.buf.readUInt16BE(off); off += 2; }
      else if (len === 127) { if (this.buf.length < off + 8) return; len = Number(this.buf.readBigUInt64BE(off)); off += 8; }
      let mask = null;
      if (masked) { if (this.buf.length < off + 4) return; mask = this.buf.slice(off, off + 4); off += 4; }
      if (this.buf.length < off + len) return;
      let payload = this.buf.slice(off, off + len);
      this.buf = this.buf.slice(off + len);
      if (mask) { payload = Buffer.from(payload); for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4]; }
      if (opcode === 8) { this.onClose(); return; }
      if (opcode === 9) { this.socket.write(wsEncode(payload, 10)); continue; }
      if (opcode === 10) continue;
      this.frags.push(payload);
      if (fin) { const msg = Buffer.concat(this.frags); this.frags = []; this.onMessage(msg); }
    }
  }
}

// ---- outbound dial: via UR https proxy (TLS + CONNECT) only ----
// Fail closed: with no UR exit configured (e.g. after a Render free-tier
// sleep/restart wipes the in-memory config), refuse the connection instead
// of dialing direct. Direct fallback would silently move the exit IP to the
// Render datacenter and break the pinned-residential-exit discipline.
// Boot persistence: set UR_HOST/UR_PORT env vars on the service to the bound
// exit so a restart restores it without waiting for the patrol re-push.
function dialTarget(host, port) {
  return new Promise((resolve, reject) => {
    if (!urHost || !urPort) {
      return reject(new Error('no UR exit configured (fail closed)'));
    }
    const s = tls.connect({ host: urHost, port: urPort, servername: urHost }, () => {
      s.write(`CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\n\r\n`);
      let buf = Buffer.alloc(0);
      const onData = chunk => {
        buf = Buffer.concat([buf, chunk]);
        const idx = buf.indexOf('\r\n\r\n');
        if (idx === -1) return;
        s.removeListener('data', onData);
        const head = buf.slice(0, idx).toString();
        if (!head.includes(' 200')) { s.destroy(); return reject(new Error('UR CONNECT: ' + head.split('\r\n')[0])); }
        const rest = buf.slice(idx + 4);
        if (rest.length) s.unshift(rest);
        resolve(s);
      };
      s.on('data', onData);
    });
    s.on('error', reject);
    s.setTimeout(30000, () => { s.destroy(); reject(new Error('dial timeout')); });
  });
}

server.on('upgrade', (req, socket) => {
  const path = (req.url || '').split('?')[0];
  if (path !== WS_PATH) { socket.destroy(); return; }
  wsAccept(req, socket);
  let remote = null, headerDone = false, pending = [];
  const parser = new WsParser(async msg => {
    if (!headerDone) {
      headerDone = true;
      try {
        // VLESS: ver(1) uuid(16) addonLen(1) addons cmd(1) port(2) addrType(1) addr payload
        if (msg.length < 24) throw new Error('short');
        const ver = msg[0];
        if (uuidBuf && !msg.slice(1, 17).equals(uuidBuf)) throw new Error('bad uuid');
        let off = 17;
        const addonLen = msg[off]; off += 1 + addonLen;
        const cmd = msg[off]; off += 1;
        if (cmd !== 1) throw new Error('udp unsupported');
        const port = msg.readUInt16BE(off); off += 2;
        const addrType = msg[off]; off += 1;
        let host;
        if (addrType === 1) { host = [...msg.slice(off, off + 4)].join('.'); off += 4; }
        else if (addrType === 2) { const l = msg[off]; off += 1; host = msg.slice(off, off + l).toString(); off += l; }
        else if (addrType === 3) {
          const parts = [];
          for (let i = 0; i < 8; i++) parts.push(msg.readUInt16BE(off + i * 2).toString(16));
          host = parts.join(':'); off += 16;
        } else throw new Error('bad addr type');
        const firstPayload = msg.slice(off);
        remote = await dialTarget(host, port);
        socket.write(wsEncode(Buffer.from([ver, 0])));
        if (firstPayload.length) remote.write(firstPayload);
        for (const p of pending) remote.write(p);
        pending = [];
        remote.on('data', d => { if (!socket.destroyed) socket.write(wsEncode(d)); });
        remote.on('close', () => socket.destroy());
        remote.on('error', () => socket.destroy());
      } catch (e) { socket.destroy(); }
      return;
    }
    if (remote) remote.write(msg); else pending.push(msg);
  }, () => { if (remote) remote.destroy(); socket.destroy(); }, socket);
  socket.on('data', chunk => parser.push(chunk));
  socket.on('error', () => { if (remote) remote.destroy(); });
  socket.on('close', () => { if (remote) remote.destroy(); });
});

server.listen(PORT, () => console.log('relay listening on', PORT));
