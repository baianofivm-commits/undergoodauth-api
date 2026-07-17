const http = require('http');
const https = require('https');

const JSONBIN_ID  = '6a597a4cf5f4af5e299a33b6';
const JSONBIN_KEY = '$2a$10$vSJZaBrPDjnx8vPWr8Kk9eLcgBEsX3UocZ0jafj13d3B3FuI.b2tu';

function getDB() {
  return new Promise((resolve, reject) => {
    const options = {
      hostname: 'api.jsonbin.io',
      path: `/v3/b/${JSONBIN_ID}/latest`,
      method: 'GET',
      headers: { 'X-Master-Key': JSONBIN_KEY }
    };
    const req = https.request(options, res => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try { resolve(JSON.parse(data).record); }
        catch(e) { reject(e); }
      });
    });
    req.on('error', reject);
    req.end();
  });
}

function saveDB(db) {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify(db);
    const options = {
      hostname: 'api.jsonbin.io',
      path: `/v3/b/${JSONBIN_ID}`,
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body),
        'X-Master-Key': JSONBIN_KEY
      }
    };
    const req = https.request(options, res => {
      res.on('data', () => {});
      res.on('end', resolve);
    });
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

function parseQuery(url) {
  const params = {};
  const idx = url.indexOf('?');
  if (idx === -1) return params;
  url.slice(idx + 1).split('&').forEach(part => {
    const [k, v] = part.split('=');
    params[decodeURIComponent(k)] = decodeURIComponent(v || '');
  });
  return params;
}

const server = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Content-Type', 'application/json');

  const url = req.url || '';

  // ── GET /api/auth?login=KEY&senha=&hwid=HWID ──
  if (url.startsWith('/api/auth')) {
    const p = parseQuery(url);
    const login = (p.login || '').trim().toUpperCase();
    const hwid  = (p.hwid  || '').trim();

    if (!login) {
      res.writeHead(400);
      return res.end(JSON.stringify({ status: 'error', message: 'Key nao informada' }));
    }

    let db;
    try { db = await getDB(); }
    catch(e) {
      res.writeHead(500);
      return res.end(JSON.stringify({ status: 'error', message: 'Erro ao conectar ao banco' }));
    }

    const keys      = db.keys      || [];
    const blacklist = db.blacklist || [];

    // Blacklist de HWID
    if (blacklist.find(b => b.tipo === 'HWID' && b.valor === hwid)) {
      res.writeHead(403);
      return res.end(JSON.stringify({ status: 'error', message: 'HWID banido' }));
    }

    // Busca a key
    const idx = keys.findIndex(k => k.key.toUpperCase() === login);
    if (idx === -1) {
      res.writeHead(404);
      return res.end(JSON.stringify({ status: 'error', message: 'Key nao encontrada' }));
    }

    const k = keys[idx];

    if (k.banned) {
      res.writeHead(403);
      return res.end(JSON.stringify({ status: 'error', message: 'Key banida' }));
    }

    // Verifica HWID vinculado
    if (k.hwid && k.hwid !== hwid) {
      res.writeHead(403);
      return res.end(JSON.stringify({ status: 'error', message: 'HWID invalido para esta key' }));
    }

    // Verifica expiração
    if (k.duracao !== 'Lifetime' && k.expiraEm && new Date() > new Date(k.expiraEm)) {
      res.writeHead(403);
      return res.end(JSON.stringify({ status: 'error', message: 'Key expirada' }));
    }

    // Primeira vez: vincula HWID e define expiração
    if (!k.hwid) {
      keys[idx].hwid = hwid;
      keys[idx].used = true;
      const duracoes = {
        '1 hora': 1/24, '2 horas': 2/24, '6 horas': 6/24, '12 horas': 12/24,
        '1 dia': 1, '1 semana': 7, '1 mes': 30, '1 mês': 30,
        '3 meses': 90, '1 ano': 365
      };
      if (duracoes[k.duracao]) {
        const exp = new Date();
        exp.setDate(exp.getDate() + duracoes[k.duracao]);
        keys[idx].expiraEm = exp.toISOString();
      }
      db.keys = keys;
      try { await saveDB(db); } catch(e) {}
    }

    res.writeHead(200);
    return res.end(JSON.stringify({
      status: 'ok',
      message: 'Autenticado com sucesso.',
      produto: k.produto,
      role: k.role,
      duracao: k.duracao
    }));
  }

  // ── GET /api/db  (dashboard usa para ler dados) ──
  if (url === '/api/db' && req.method === 'GET') {
    try {
      const db = await getDB();
      res.writeHead(200);
      return res.end(JSON.stringify(db));
    } catch(e) {
      res.writeHead(500);
      return res.end(JSON.stringify({ error: 'Erro ao ler banco' }));
    }
  }

  // ── POST /api/db  (dashboard usa para salvar dados) ──
  if (url === '/api/db' && req.method === 'POST') {
    let body = '';
    req.on('data', chunk => body += chunk);
    req.on('end', async () => {
      try {
        const data = JSON.parse(body);
        await saveDB(data);
        res.writeHead(200);
        res.end(JSON.stringify({ ok: true }));
      } catch(e) {
        res.writeHead(500);
        res.end(JSON.stringify({ error: 'Erro ao salvar' }));
      }
    });
    return;
  }

  res.writeHead(404);
  res.end(JSON.stringify({ error: 'Rota nao encontrada' }));
});

const PORT = process.env.PORT || 8080;
server.listen(PORT, () => console.log(`AstroAuth API rodando na porta ${PORT}`));

server.on('error', (err) => {
  console.error('Erro no servidor:', err);
});

process.on('uncaughtException', (err) => {
  console.error('Erro nao tratado:', err);
});

process.on('unhandledRejection', (reason) => {
  console.error('Promise rejeitada:', reason);
});
