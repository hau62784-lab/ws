'use strict';

const http = require('node:http');
const crypto = require('node:crypto');

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function intEnv(name, fallback) {
  const value = parseInt(process.env[name] || '', 10);
  return Number.isFinite(value) && value > 0 ? value : fallback;
}

const PORT = intEnv('PORT', 8080);
const HOST = process.env.HOST || '0.0.0.0';
const MAX_PAYLOAD_BYTES = intEnv('MAX_PAYLOAD_BYTES', 262144);
const MAX_BUFFERED_BYTES = intEnv('MAX_BUFFERED_BYTES', 1048576);
const HEARTBEAT_MS = intEnv('HEARTBEAT_MS', 25000);

const startedAt = Date.now();
const clients = new Set();
const rooms = new Map();
let nextClientId = 1;

function sanitizeRoom(value) {
  const room = String(value || 'default').trim();
  if (!room || room.length > 64 || !/^[A-Za-z0-9_.:-]+$/.test(room)) return null;
  return room;
}

function sanitizeRole(value) {
  const role = String(value || 'peer').trim().toLowerCase();
  if (role === 'a' || role === 'sender') return 'a';
  if (role === 'b' || role === 'receiver') return 'b';
  return 'peer';
}

function buildFrame(opcode, payload) {
  const body = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload || ''), 'utf8');
  const len = body.length;
  let header;
  if (len <= 125) {
    header = Buffer.allocUnsafe(2);
    header[1] = len;
  } else if (len <= 65535) {
    header = Buffer.allocUnsafe(4);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  header[0] = 0x80 | (opcode & 0x0f);
  return Buffer.concat([header, body]);
}

function sendFrame(client, opcode, payload) {
  if (client.closed || client.socket.destroyed || !client.socket.writable) return false;
  if (client.socket.writableLength > MAX_BUFFERED_BYTES) {
    client.socket.destroy();
    return false;
  }
  try {
    client.socket.write(buildFrame(opcode, payload));
    return true;
  } catch (e) {
    client.socket.destroy();
    return false;
  }
}

function sendJson(client, value) {
  return sendFrame(client, 0x1, JSON.stringify(value));
}

function roomPeers(room, exclude) {
  const set = rooms.get(room);
  if (!set) return [];
  const out = [];
  for (const client of set) if (client !== exclude) out.push(client);
  return out;
}

function removeClient(client) {
  if (client.removed) return;
  client.removed = true;
  client.closed = true;
  clients.delete(client);
  const set = rooms.get(client.room);
  if (set) {
    set.delete(client);
    if (!set.size) rooms.delete(client.room);
  }
}

function closeClient(client, code, reason) {
  if (client.closed) return;
  client.closed = true;
  let payload = Buffer.alloc(0);
  if (code) {
    const text = Buffer.from(String(reason || '').slice(0, 120), 'utf8');
    payload = Buffer.allocUnsafe(2 + text.length);
    payload.writeUInt16BE(code, 0);
    text.copy(payload, 2);
  }
  try {
    if (!client.socket.destroyed && client.socket.writable) client.socket.end(buildFrame(0x8, payload));
    else client.socket.destroy();
  } catch (e) {
    try { client.socket.destroy(); } catch (e2) {}
  }
  removeClient(client);
}

function routeMessage(client, opcode, payload) {
  let parsed = null;
  if (opcode === 0x1) {
    const text = payload.toString('utf8').trim();
    if (!text) return;
    if (text[0] === '{') {
      try { parsed = JSON.parse(text); } catch (e) { parsed = null; }
    }
    if (parsed && typeof parsed === 'object' && parsed.type === 'ping') {
      sendJson(client, { type: 'pong', ts: Date.now() });
      return;
    }
  }

  let targetRole = null;
  if (parsed && typeof parsed === 'object' && typeof parsed.to === 'string') {
    const requested = parsed.to.trim().toLowerCase();
    targetRole = sanitizeRole(requested);
    if (targetRole === 'peer') targetRole = null;
  } else if (client.role === 'a') {
    targetRole = 'b';
  } else if (client.role === 'b') {
    targetRole = 'a';
  }

  const peers = roomPeers(client.room, client);
  let sent = 0;
  for (const peer of peers) {
    if (targetRole && peer.role !== targetRole && peer.role !== 'peer') continue;
    if (!targetRole && client.role !== 'peer' && peer.role === client.role) continue;
    if (sendFrame(peer, opcode, payload)) sent++;
  }

  if (!sent && targetRole) {
    sendJson(client, {
      type: 'peer_offline',
      room: client.room,
      target: targetRole,
      ts: Date.now()
    });
  }
}

function handleFrame(client, fin, opcode, payload) {
  if (client.closed) return;
  client.lastSeen = Date.now();

  if (opcode === 0x8) {
    closeClient(client, 1000, '');
    return;
  }
  if (opcode === 0x9) {
    sendFrame(client, 0xa, payload);
    return;
  }
  if (opcode === 0xa) {
    return;
  }

  if (opcode === 0x1 || opcode === 0x2) {
    if (client.fragmentOpcode !== 0) {
      closeClient(client, 1002, 'unexpected data frame');
      return;
    }
    if (fin) {
      routeMessage(client, opcode, payload);
      return;
    }
    client.fragmentOpcode = opcode;
    client.fragments = [payload];
    client.fragmentBytes = payload.length;
    return;
  }

  if (opcode === 0x0) {
    if (client.fragmentOpcode === 0) {
      closeClient(client, 1002, 'unexpected continuation');
      return;
    }
    client.fragmentBytes += payload.length;
    if (client.fragmentBytes > MAX_PAYLOAD_BYTES) {
      closeClient(client, 1009, 'message too large');
      return;
    }
    client.fragments.push(payload);
    if (!fin) return;
    const full = Buffer.concat(client.fragments, client.fragmentBytes);
    const originalOpcode = client.fragmentOpcode;
    client.fragmentOpcode = 0;
    client.fragments = [];
    client.fragmentBytes = 0;
    routeMessage(client, originalOpcode, full);
    return;
  }

  closeClient(client, 1002, 'unsupported opcode');
}

function processBuffer(client, chunk) {
  if (!chunk || !chunk.length) return;
  client.buffer = client.buffer.length ? Buffer.concat([client.buffer, chunk]) : chunk;

  while (!client.closed) {
    const buf = client.buffer;
    if (buf.length < 2) return;

    const b0 = buf[0];
    const b1 = buf[1];
    const fin = (b0 & 0x80) !== 0;
    const rsv = b0 & 0x70;
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let len = b1 & 0x7f;
    let offset = 2;

    if (rsv) {
      closeClient(client, 1002, 'reserved bits');
      return;
    }
    if (len === 126) {
      if (buf.length < 4) return;
      len = buf.readUInt16BE(2);
      offset = 4;
    } else if (len === 127) {
      if (buf.length < 10) return;
      const big = buf.readBigUInt64BE(2);
      if (big > BigInt(MAX_PAYLOAD_BYTES)) {
        closeClient(client, 1009, 'message too large');
        return;
      }
      len = Number(big);
      offset = 10;
    }
    if (len > MAX_PAYLOAD_BYTES) {
      closeClient(client, 1009, 'message too large');
      return;
    }
    if (!masked) {
      closeClient(client, 1002, 'client frames must be masked');
      return;
    }
    if (opcode >= 0x8 && (!fin || len > 125)) {
      closeClient(client, 1002, 'bad control frame');
      return;
    }
    if (opcode !== 0x0 && opcode !== 0x1 && opcode !== 0x2 && opcode !== 0x8 && opcode !== 0x9 && opcode !== 0xa) {
      closeClient(client, 1002, 'unknown opcode');
      return;
    }
    if (buf.length < offset + 4 + len) return;

    const mask = buf.subarray(offset, offset + 4);
    offset += 4;
    const payload = Buffer.allocUnsafe(len);
    for (let i = 0; i < len; i++) payload[i] = buf[offset + i] ^ mask[i & 3];
    const consumed = offset + len;
    client.buffer = consumed === buf.length ? Buffer.alloc(0) : buf.subarray(consumed);
    handleFrame(client, fin, opcode, payload);
  }
}

function writeHttp(socket, statusCode, statusText, body, extraHeaders) {
  const payload = Buffer.from(body || '', 'utf8');
  const headers = [
    'HTTP/1.1 ' + statusCode + ' ' + statusText,
    'Content-Type: text/plain; charset=utf-8',
    'Content-Length: ' + payload.length,
    'Connection: close'
  ];
  if (extraHeaders) headers.push(...extraHeaders);
  try {
    socket.end(headers.join('\r\n') + '\r\n\r\n' + payload);
  } catch (e) {
    try { socket.destroy(); } catch (e2) {}
  }
}

function handleUpgrade(req, socket, head) {
  socket.on('error', () => {});
  socket.setNoDelay(true);
  socket.setKeepAlive(true, 30000);

  let url;
  try { url = new URL(req.url || '/', 'http://localhost'); }
  catch (e) { writeHttp(socket, 400, 'Bad Request', 'Bad URL'); return; }

  if (url.pathname !== '/ws') {
    writeHttp(socket, 404, 'Not Found', 'Not Found');
    return;
  }
  const key = req.headers['sec-websocket-key'];
  const upgrade = String(req.headers.upgrade || '').toLowerCase();
  const version = String(req.headers['sec-websocket-version'] || '');
  if (req.method !== 'GET' || upgrade !== 'websocket' || !key || version !== '13') {
    writeHttp(socket, 400, 'Bad Request', 'Invalid WebSocket handshake');
    return;
  }

  const room = sanitizeRoom(url.searchParams.get('room') || url.searchParams.get('r'));
  if (!room) {
    writeHttp(socket, 400, 'Bad Request', 'Invalid room');
    return;
  }
  const role = sanitizeRole(url.searchParams.get('role') || url.searchParams.get('as'));

  const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + accept + '\r\n\r\n'
  );

  const client = {
    id: nextClientId++,
    socket,
    room,
    role,
    buffer: Buffer.alloc(0),
    fragments: [],
    fragmentOpcode: 0,
    fragmentBytes: 0,
    closed: false,
    removed: false,
    lastSeen: Date.now()
  };
  clients.add(client);
  if (!rooms.has(room)) rooms.set(room, new Set());
  rooms.get(room).add(client);

  socket.on('data', chunk => processBuffer(client, chunk));
  socket.on('error', () => { removeClient(client); });
  socket.on('close', () => { removeClient(client); });

  sendJson(client, {
    type: 'ready',
    id: client.id,
    room,
    role,
    peers: roomPeers(room, client).map(peer => ({ id: peer.id, role: peer.role })),
    ts: Date.now()
  });
  if (head && head.length) processBuffer(client, head);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || '/', 'http://localhost');
  if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/health' || url.pathname === '/healthz')) {
    const body = JSON.stringify({
      ok: true,
      service: 'autopick-ws-relay',
      connections: clients.size,
      rooms: rooms.size,
      uptimeSec: Math.floor((Date.now() - startedAt) / 1000),
      ts: Date.now()
    });
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'Access-Control-Allow-Origin': '*'
    });
    res.end(body);
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Not Found');
});
server.on('upgrade', handleUpgrade);
server.on('clientError', (err, socket) => {
  try { socket.end('HTTP/1.1 400 Bad Request\r\n\r\n'); } catch (e) {}
});

const heartbeat = setInterval(() => {
  const now = Date.now();
  for (const client of Array.from(clients)) {
    if (now - client.lastSeen > HEARTBEAT_MS * 2) {
      client.socket.destroy();
      removeClient(client);
      continue;
    }
    sendFrame(client, 0x9, Buffer.alloc(0));
  }
}, HEARTBEAT_MS);

function shutdown() {
  clearInterval(heartbeat);
  for (const client of Array.from(clients)) closeClient(client, 1001, 'server shutdown');
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 3000).unref();
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

if (require.main === module) {
  server.listen(PORT, HOST, () => {
    console.log('[ws-relay] listening on ' + HOST + ':' + PORT);
  });
}

module.exports = { server, shutdown };
