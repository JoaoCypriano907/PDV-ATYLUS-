const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const Validators = require('./js/cadastro.js');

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
  '.ico': 'image/x-icon',
  '.exe': 'application/octet-stream',
  '.dmg': 'application/octet-stream',
  '.apk': 'application/vnd.android.package-archive'
};

// Armazenamento em memória com hash scrypt + salt aleatório (nunca armazena senha em texto puro)
const usersByContact = new Map();
const usersByCpf = new Map();
const usersByCnpj = new Map();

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
    const field = String(body.field || '').toLowerCase();
    if (field === 'cpf') {
      const digits = Validators.onlyDigits(body.value);
      if (digits && usersByCpf.has(digits)) {
        sendJson(res, 409, { available: false, message: 'Este CPF já está cadastrado na plataforma.' });
      } else {
        sendJson(res, 200, { available: true });
      }
      return true;
    }
    if (field === 'cnpj') {
      const digits = Validators.onlyDigits(body.value);
      if (digits && usersByCnpj.has(digits)) {
        sendJson(res, 409, { available: false, message: 'Este CNPJ já está cadastrado na plataforma.' });
      } else {
        sendJson(res, 200, { available: true });
      }
      return true;
    }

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
    const nameRes = Validators.validateFullName(body.fullName);
    const contactRes = Validators.validateContact(body.contact || body.email || body.phone);
    const companyRes = Validators.validateCompanyName(body.companyName);
    const cpfDigits = Validators.onlyDigits(body.cpf);
    const cnpjDigits = Validators.onlyDigits(body.cnpj);
    const cpfRes = Validators.validateCpfField(cpfDigits, cnpjDigits);
    const cnpjRes = Validators.validateCnpjField(cnpjDigits, cpfDigits);
    const pwdRes = Validators.validatePassword(body.password);
    const termsRes = Validators.validateTerms(Boolean(body.acceptedTerms));

    const errors = {};
    if (!nameRes.valid) errors.fullName = nameRes.error;
    if (!contactRes.valid) errors.contact = contactRes.error;
    if (!companyRes.valid) errors.companyName = companyRes.error;
    if (!cpfRes.valid) errors.cpf = cpfRes.error;
    if (!cnpjRes.valid) errors.cnpj = cnpjRes.error;
    if (!pwdRes.valid) errors.password = pwdRes.error;
    if (!termsRes.valid) errors.acceptTerms = termsRes.error;

    if (Object.keys(errors).length > 0) {
      sendJson(res, 422, { success: false, message: 'Revise os campos informados.', errors });
      return true;
    }

    if (usersByContact.has(contactRes.normalized)) {
      sendJson(res, 409, {
        success: false,
        code: contactRes.type,
        message: contactRes.type === 'email'
          ? 'Este e-mail já possui cadastro no Atylus PDV.'
          : 'Este celular já possui cadastro no Atylus PDV.'
      });
      return true;
    }
    if (cpfDigits && usersByCpf.has(cpfDigits)) {
      sendJson(res, 409, {
        success: false,
        code: 'cpf',
        message: 'Este CPF já possui cadastro no Atylus PDV.'
      });
      return true;
    }
    if (cnpjDigits && usersByCnpj.has(cnpjDigits)) {
      sendJson(res, 409, {
        success: false,
        code: 'cnpj',
        message: 'Este CNPJ já possui cadastro no Atylus PDV.'
      });
      return true;
    }

    const userRecord = {
      id: crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(12).toString('hex'),
      fullName: nameRes.value,
      contact: contactRes.normalized,
      contactType: contactRes.type,
      companyName: companyRes.value,
      cpf: cpfDigits,
      cnpj: cnpjDigits,
      passwordHash: hashPassword(body.password),
      createdAt: new Date().toISOString()
    };
    usersByContact.set(contactRes.normalized, userRecord);
    if (cpfDigits) usersByCpf.set(cpfDigits, userRecord);
    if (cnpjDigits) usersByCnpj.set(cnpjDigits, userRecord);

    sendJson(res, 201, {
      success: true,
      user: {
        id: userRecord.id,
        fullName: userRecord.fullName,
        contact: userRecord.contact,
        contactType: userRecord.contactType,
        companyName: userRecord.companyName,
        cpf: userRecord.cpf,
        cnpj: userRecord.cnpj,
        createdAt: userRecord.createdAt
      }
    });
    return true;
  }

  if (cleanUrl === '/api/auth/login') {
    const rawId = String(body.identifier || '').trim();
    const password = String(body.password || '');
    const idInfo = normalizeContact(rawId);

    let found = usersByContact.get(idInfo.normalized)
      || usersByCpf.get(idInfo.normalized)
      || usersByCnpj.get(idInfo.normalized);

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

  fs.stat(safePath, (err, stats) => {
    if (err || !stats.isFile()) {
      if (!err || err.code === 'ENOENT') {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('404 Não Encontrado');
      } else {
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end(`Erro no servidor: ${err.code}`);
      }
      return;
    }

    const headers = {
      'Content-Type': contentType,
      'Content-Length': stats.size
    };
    if (ext === '.exe' || ext === '.dmg' || ext === '.apk') {
      headers['Content-Disposition'] = `attachment; filename="${path.basename(safePath)}"`;
    }

    res.writeHead(200, headers);
    const stream = fs.createReadStream(safePath);
    stream.on('error', (streamErr) => {
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      }
      res.end(`Erro no servidor: ${streamErr.code || 'READ_ERROR'}`);
    });
    res.on('close', () => {
      stream.destroy();
    });
    stream.pipe(res);
  });
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`Servidor PDV ATYLUS ativo em: http://localhost:${PORT}`);
});
