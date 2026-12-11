const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = 3000;
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.ico': 'image/x-icon'
};

// Armazenamento em memória com hash scrypt + salt aleatório (nunca armazena senha em texto puro)
const usersByContact = new Map();

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  const [salt, keyHex] = String(storedHash || '').split(':');
  if (!salt || !keyHex) return false;
  const derived = crypto.scryptSync(String(password), salt, 64);
  const storedBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(derived, storedBuf);
}

function sendJson(res, statusCode, payload) {
  res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(payload));
}

function readJsonBody(req, maxBytes = 16384) {
  return new Promise((resolve, reject) => {
    let body = '';
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      body += chunk.toString('utf8');
    });
    req.on('end', () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (_) {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

function normalizeContact(raw) {
  const str = String(raw || '').trim();
  if (!str) return { type: null, normalized: '' };
  if (str.includes('@') || /[A-Za-zÀ-ÿ]/.test(str)) {
    return { type: 'email', normalized: str.toLowerCase() };
  }
  const digits = str.replace(/\D/g, '');
  return { type: 'phone', normalized: digits };
}

async function handleApiRequest(req, res, cleanUrl) {
  if (req.method === 'GET' && cleanUrl === '/api/health') {
    sendJson(res, 200, { ok: true });
    return true;
  }

  if (req.method !== 'POST') {
    sendJson(res, 405, { success: false, message: 'Método não permitido.' });
    return true;
  }

  let body;
  try {
    body = await readJsonBody(req);
  } catch (err) {
    const status = err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400;
    sendJson(res, status, { success: false, message: 'Corpo da requisição inválido.' });
    return true;
  }

  if (cleanUrl === '/api/users/check-availability') {
    const info = normalizeContact(body.value);
    const exists = Boolean(info.normalized && usersByContact.has(info.normalized));
    if (exists) {
      sendJson(res, 409, {
        available: false,
        message: info.type === 'email'
          ? 'Este e-mail já está cadastrado na plataforma.'
          : 'Este celular já está cadastrado na plataforma.'
      });
    } else {
      sendJson(res, 200, { available: true });
    }
    return true;
  }

  if (cleanUrl === '/api/users/register') {
    const fullName = String(body.fullName || '').trim().replace(/\s+/g, ' ');
    const contactInfo = normalizeContact(body.contact || body.email || body.phone);
    const password = String(body.password || '');
    const acceptedTerms = Boolean(body.acceptedTerms);

    const errors = {};
    if (fullName.length < 5 || fullName.split(' ').length < 2) {
      errors.fullName = 'Informe seu nome completo (nome e sobrenome).';
    }
    if (!contactInfo.normalized) {
      errors.contact = 'Informe um celular com DDD ou e-mail válido.';
    } else if (contactInfo.type === 'email' && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(contactInfo.normalized)) {
      errors.contact = 'Informe um e-mail válido.';
    } else if (contactInfo.type === 'phone' && (contactInfo.normalized.length < 10 || contactInfo.normalized.length > 11)) {
      errors.contact = 'Informe um celular válido com DDD.';
    }
    if (password.length < 8 || !/[A-Za-zÀ-ÿ]/.test(password) || !/\d/.test(password)) {
      errors.password = 'A senha deve ter no mínimo 8 caracteres com letras e números.';
    }
    if (!acceptedTerms) {
      errors.acceptTerms = 'É necessário aceitar os Termos de Uso e a Política de Privacidade.';
    }

    if (Object.keys(errors).length > 0) {
      sendJson(res, 422, { success: false, message: 'Revise os campos informados.', errors });
      return true;
    }

    if (usersByContact.has(contactInfo.normalized)) {
      sendJson(res, 409, {
        success: false,
        code: contactInfo.type,
        message: contactInfo.type === 'email'
          ? 'Este e-mail já possui cadastro no Atylus PDV.'
          : 'Este celular já possui cadastro no Atylus PDV.'
      });
      return true;
    }

    const userRecord = {
      id: crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(12).toString('hex'),
      fullName,
      contact: contactInfo.normalized,
      contactType: contactInfo.type,
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString()
    };
    usersByContact.set(contactInfo.normalized, userRecord);

    sendJson(res, 201, {
      success: true,
      user: {
        id: userRecord.id,
        fullName: userRecord.fullName,
        contact: userRecord.contact,
        contactType: userRecord.contactType,
        createdAt: userRecord.createdAt
      }
    });
    return true;
  }

  if (cleanUrl === '/api/auth/login') {
    const rawId = String(body.identifier || '').trim();
    const password = String(body.password || '');
    const idInfo = normalizeContact(rawId);

    let found = usersByContact.get(idInfo.normalized);
    if (!found && rawId) {
      const lowered = rawId.toLowerCase();
      for (const user of usersByContact.values()) {
        if (user.fullName.toLowerCase() === lowered) {
          found = user;
          break;
        }
      }
    }

    if (!found || !verifyPassword(password, found.passwordHash)) {
      sendJson(res, 401, {
        success: false,
        message: 'Usuário/e-mail ou senha inválidos. Se ainda não criou sua conta, cadastre-se ao lado.'
      });
      return true;
    }

    sendJson(res, 200, {
      success: true,
      user: {
        id: found.id,
        fullName: found.fullName,
        contact: found.contact
      }
    });
    return true;
  }

  if (cleanUrl === '/api/auth/forgot-password') {
    const rawId = String(body.identifier || '').trim();
    if (!rawId || rawId.length < 3) {
      sendJson(res, 400, { success: false, message: 'Informe um e-mail, celular ou usuário válido.' });
      return true;
    }
    sendJson(res, 200, {
      success: true,
      message: 'Se houver uma conta associada a este contato, você receberá as instruções de redefinição. Para atendimento imediato, fale no WhatsApp (21) 97315-8363.'
    });
    return true;
  }

  sendJson(res, 404, { success: false, message: 'Rota de API não encontrada.' });
  return true;
}

const server = http.createServer(async (req, res) => {
  const cleanUrl = (req.url || '/').split('?')[0].split('#')[0];

  if (cleanUrl.startsWith('/api/')) {
    await handleApiRequest(req, res, cleanUrl);
    return;
  }

  const relativePath = cleanUrl === '/' ? 'index.html' : cleanUrl.replace(/^\/+/, '');
  const safePath = path.resolve(__dirname, relativePath);
  if (!safePath.startsWith(__dirname)) {
    res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('403 Acesso Negado');
    return;
  }

  const ext = path.extname(safePath).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';

  fs.readFile(safePath, (err, content) => {
    if (err) {
      if (err.code === 'ENOENT') {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('404 Não Encontrado');
      } else {
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end(`Erro no servidor: ${err.code}`);
      }
    } else {
      res.writeHead(200, { 'Content-Type': contentType });
      res.end(content, 'utf-8');
    }
  });
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`Servidor PDV ATYLUS ativo em: http://localhost:${PORT}`);
});
