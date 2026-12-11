/**
 * Atylus PDV — Zona de Cadastro & Acesso (Split Login + Cadastro)
 * Validação, máscaras inteligentes, recuperação de senha, Google OAuth hook e integração com API.
 *
 * Segurança:
 * - Senhas nunca são armazenadas em localStorage, sessionStorage, cookies ou URL.
 * - Nenhuma simulação de cadastro ou autenticação ocorre sem resposta real do servidor.
 * - O backend deve aplicar hash seguro (ex.: scrypt, Argon2id ou bcrypt) antes de persistir senhas.
 */

(function (globalScope) {
  'use strict';

  const DEFAULT_API_CONFIG = {
    apiBaseUrl: '',
    registerEndpoint: '',
    checkDuplicateEndpoint: '',
    loginEndpoint: '',
    forgotPasswordEndpoint: '',
    googleAuthUrl: '',
    timeoutMs: 12000
  };

  function getApiConfig() {
    const userConfig = globalScope.ATYLUS_API_CONFIG || {};
    return Object.assign({}, DEFAULT_API_CONFIG, userConfig);
  }

  function resolveEndpoint(endpointKey, defaultPath) {
    const cfg = getApiConfig();
    const explicit = cfg[endpointKey];
    if (explicit && typeof explicit === 'string' && explicit.trim()) {
      return { url: explicit.trim(), isExplicit: true };
    }
    if (cfg.apiBaseUrl && typeof cfg.apiBaseUrl === 'string' && cfg.apiBaseUrl.trim()) {
      return { url: cfg.apiBaseUrl.trim().replace(/\/+$/, '') + defaultPath, isExplicit: true };
    }
    if (typeof window !== 'undefined' && (window.location.protocol === 'http:' || window.location.protocol === 'https:')) {
      return { url: defaultPath, isExplicit: false };
    }
    return { url: '', isExplicit: false };
  }

  /* ========================================================================
     1. MÁSCARAS E DETECÇÃO INTELIGENTE
     ======================================================================== */
  function onlyDigits(value) {
    return String(value || '').replace(/\D/g, '');
  }

  function formatCpf(value) {
    const digits = onlyDigits(value).slice(0, 11);
    if (!digits) return '';
    let formatted = digits.replace(/(\d{3})(\d)/, '$1.$2');
    formatted = formatted.replace(/(\d{3})(\d)/, '$1.$2');
    formatted = formatted.replace(/(\d{3})(\d{1,2})$/, '$1-$2');
    return formatted;
  }

  function formatCnpj(value) {
    const digits = onlyDigits(value).slice(0, 14);
    if (!digits) return '';
    let formatted = digits.replace(/^(\d{2})(\d)/, '$1.$2');
    formatted = formatted.replace(/^(\d{2})\.(\d{3})(\d)/, '$1.$2.$3');
    formatted = formatted.replace(/\.(\d{3})(\d)/, '.$1/$2');
    formatted = formatted.replace(/(\d{4})(\d)/, '$1-$2');
    return formatted;
  }

  function formatCpfCnpj(value) {
    const digits = onlyDigits(value).slice(0, 14);
    if (!digits) return '';
    return digits.length <= 11 ? formatCpf(digits) : formatCnpj(digits);
  }

  function formatPhone(value) {
    const digits = onlyDigits(value).slice(0, 11);
    if (!digits) return '';

    if (digits.length <= 2) {
      return `(${digits}`;
    }
    if (digits.length <= 6) {
      return `(${digits.slice(0, 2)}) ${digits.slice(2)}`;
    }
    if (digits.length <= 10) {
      return `(${digits.slice(0, 2)}) ${digits.slice(2, 6)}-${digits.slice(6)}`;
    }
    return `(${digits.slice(0, 2)}) ${digits.slice(2, 7)}-${digits.slice(7)}`;
  }

  function detectContactType(value) {
    const str = String(value || '').trim();
    if (!str) return null;
    if (str.includes('@') || /[A-Za-zÀ-ÿ]/.test(str)) {
      return 'email';
    }
    const digits = onlyDigits(str);
    return digits.length > 0 ? 'phone' : null;
  }

  function formatContactInput(value) {
    const raw = String(value || '');
    if (!raw) return '';

    // Se contém letra ou '@', mantém texto limpo de e-mail (remove máscara de telefone residual)
    if (raw.includes('@') || /[A-Za-zÀ-ÿ]/.test(raw)) {
      if (/^\(\d{2}\)\s?/.test(raw)) {
        return raw.replace(/^\((\d{2})\)\s?/, '$1').replace(/-/g, '');
      }
      return raw;
    }

    // Se é numérico/telefone e tem pelo menos 3 dígitos, aplica máscara BR
    if (/^[\d\s()-]+$/.test(raw)) {
      const digits = onlyDigits(raw);
      if (digits.length >= 3) {
        return formatPhone(digits);
      }
    }
    return raw;
  }

  function detectDocumentType(value) {
    const digits = onlyDigits(value);
    if (!digits.length) return null;
    return digits.length <= 11 ? 'CPF' : 'CNPJ';
  }

  /* ========================================================================
     2. VALIDADORES PUROS
     ======================================================================== */
  function validateFullName(value) {
    const cleaned = String(value || '').trim().replace(/\s+/g, ' ');
    if (!cleaned) {
      return { valid: false, value: '', error: 'Informe seu nome completo.' };
    }
    if (cleaned.length < 5) {
      return { valid: false, value: cleaned, error: 'Informe nome e sobrenome.' };
    }
    const words = cleaned.split(' ').filter(Boolean);
    if (words.length < 2 || words.every((w) => w.length < 2)) {
      return { valid: false, value: cleaned, error: 'Digite nome e sobrenome.' };
    }
    if (!/^[\p{L}\s'.-]+$/u.test(cleaned)) {
      return { valid: false, value: cleaned, error: 'O nome deve conter apenas letras.' };
    }
    return { valid: true, value: cleaned, error: '' };
  }

  function validateCpf(rawDigits) {
    const digits = onlyDigits(rawDigits);
    if (digits.length !== 11 || /^(\d)\1{10}$/.test(digits)) {
      return false;
    }

    let sum = 0;
    for (let i = 0; i < 9; i++) {
      sum += Number(digits[i]) * (10 - i);
    }
    let remainder = (sum * 10) % 11;
    if (remainder === 10) remainder = 0;
    if (remainder !== Number(digits[9])) return false;

    sum = 0;
    for (let i = 0; i < 10; i++) {
      sum += Number(digits[i]) * (11 - i);
    }
    remainder = (sum * 10) % 11;
    if (remainder === 10) remainder = 0;
    return remainder === Number(digits[10]);
  }

  function validateCnpj(rawDigits) {
    const digits = onlyDigits(rawDigits);
    if (digits.length !== 14 || /^(\d)\1{13}$/.test(digits)) {
      return false;
    }

    const weights1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
    const weights2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];

    let sum = 0;
    for (let i = 0; i < 12; i++) {
      sum += Number(digits[i]) * weights1[i];
    }
    let mod = sum % 11;
    const digit1 = mod < 2 ? 0 : 11 - mod;
    if (digit1 !== Number(digits[12])) return false;

    sum = 0;
    for (let i = 0; i < 13; i++) {
      sum += Number(digits[i]) * weights2[i];
    }
    mod = sum % 11;
    const digit2 = mod < 2 ? 0 : 11 - mod;
    return digit2 === Number(digits[13]);
  }

  function validateCpfOrCnpj(value) {
    const digits = onlyDigits(value);
    if (!digits) {
      return { valid: false, type: null, digits: '', error: 'Informe seu CPF ou CNPJ.' };
    }
    if (digits.length === 11) {
      if (!validateCpf(digits)) {
        return { valid: false, type: 'CPF', digits, error: 'CPF inválido. Verifique os números digitados.' };
      }
      return { valid: true, type: 'CPF', digits, error: '' };
    }
    if (digits.length === 14) {
      if (!validateCnpj(digits)) {
        return { valid: false, type: 'CNPJ', digits, error: 'CNPJ inválido. Verifique os números digitados.' };
      }
      return { valid: true, type: 'CNPJ', digits, error: '' };
    }
    if (digits.length < 11) {
      return { valid: false, type: 'CPF', digits, error: 'CPF incompleto. Informe 11 dígitos.' };
    }
    return { valid: false, type: 'CNPJ', digits, error: 'CNPJ incompleto. Informe 14 dígitos.' };
  }

  function validateEmail(value) {
    const cleaned = String(value || '').trim().toLowerCase();
    if (!cleaned) {
      return { valid: false, value: '', error: 'Informe seu e-mail.' };
    }
    if (cleaned.length > 254 || cleaned.includes('..')) {
      return { valid: false, value: cleaned, error: 'Informe um e-mail válido (ex: contato@empresa.com).' };
    }
    const emailRegex = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i;
    if (!emailRegex.test(cleaned)) {
      return { valid: false, value: cleaned, error: 'Informe um e-mail válido (ex: contato@empresa.com).' };
    }
    return { valid: true, value: cleaned, error: '' };
  }

  function validatePhone(value) {
    const digits = onlyDigits(value);
    if (!digits) {
      return { valid: false, digits: '', error: 'Informe seu celular com DDD.' };
    }
    if (digits.length < 10 || digits.length > 11) {
      return { valid: false, digits, error: 'Informe um celular ou telefone válido com DDD.' };
    }
    if (/^(\d)\1+$/.test(digits)) {
      return { valid: false, digits, error: 'Número de celular inválido.' };
    }
    const ddd = Number(digits.slice(0, 2));
    if (ddd < 11 || ddd > 99 || ddd % 10 === 0) {
      return { valid: false, digits, error: 'DDD inválido. Informe um DDD brasileiro válido.' };
    }
    if (digits.length === 11 && digits[2] !== '9') {
      return { valid: false, digits, error: 'Celular com 11 dígitos deve iniciar com 9 após o DDD.' };
    }
    return { valid: true, digits, error: '' };
  }

  function validateContact(value) {
    const cleaned = String(value || '').trim();
    if (!cleaned) {
      return { valid: false, type: null, normalized: '', display: '', error: 'Informe seu celular com DDD ou e-mail.' };
    }
    const type = detectContactType(cleaned);
    if (type === 'email') {
      const res = validateEmail(cleaned);
      return {
        valid: res.valid,
        type: 'email',
        normalized: res.value,
        display: res.value,
        error: res.error
      };
    }
    const phoneRes = validatePhone(cleaned);
    return {
      valid: phoneRes.valid,
      type: 'phone',
      normalized: phoneRes.digits,
      display: phoneRes.valid ? formatPhone(phoneRes.digits) : cleaned,
      error: phoneRes.error
    };
  }

  function validateLoginIdentifier(value) {
    const cleaned = String(value || '').trim();
    if (!cleaned) {
      return { valid: false, normalized: '', error: 'Informe seu e-mail, celular ou nome de usuário.' };
    }
    if (cleaned.includes('@')) {
      const emailRes = validateEmail(cleaned);
      return { valid: emailRes.valid, normalized: emailRes.value, error: emailRes.error };
    }
    if (/^[\d\s().-]+$/.test(cleaned)) {
      const digits = onlyDigits(cleaned);
      if (digits.length === 10 || digits.length === 11 || digits.length === 14) {
        return { valid: true, normalized: digits, error: '' };
      }
      return { valid: false, normalized: digits, error: 'Informe um celular, CPF/CNPJ, e-mail ou nome de usuário válido.' };
    }
    if (cleaned.length < 3) {
      return { valid: false, normalized: cleaned, error: 'O nome de usuário deve ter pelo menos 3 caracteres.' };
    }
    return { valid: true, normalized: cleaned.toLowerCase(), error: '' };
  }

  function evaluatePasswordStrength(value) {
    const str = String(value || '');
    if (!str) {
      return { level: 'none', label: 'Aguardando', hasMinLength: false, hasLetter: false, hasNumber: false };
    }
    const hasMinLength = str.length >= 8;
    const hasLetter = /[A-Za-zÀ-ÿ]/.test(str);
    const hasNumber = /\d/.test(str);
    const hasMixedCase = /[a-z]/.test(str) && /[A-Z]/.test(str);
    const hasSymbol = /[^A-Za-z0-9\s]/.test(str);

    if (!hasMinLength || !hasLetter || !hasNumber) {
      return { level: 'weak', label: 'Fraca', hasMinLength, hasLetter, hasNumber };
    }
    if (str.length >= 10 || (hasMixedCase && hasSymbol)) {
      return { level: 'strong', label: 'Forte', hasMinLength, hasLetter, hasNumber };
    }
    return { level: 'medium', label: 'Média', hasMinLength, hasLetter, hasNumber };
  }

  function validatePassword(value) {
    const str = String(value || '');
    if (!str) {
      return { valid: false, error: 'Crie uma senha para sua conta.' };
    }
    if (!str.trim()) {
      return { valid: false, error: 'A senha não pode conter apenas espaços.' };
    }
    if (str.length < 8) {
      return { valid: false, error: 'A senha deve ter no mínimo 8 caracteres.' };
    }
    if (str.length > 128) {
      return { valid: false, error: 'A senha deve ter no máximo 128 caracteres.' };
    }
    if (!/[A-Za-zÀ-ÿ]/.test(str) || !/\d/.test(str)) {
      return { valid: false, error: 'A senha deve combinar letras e números.' };
    }
    return { valid: true, error: '' };
  }

  function validateCompanyName(value) {
    const cleaned = String(value || '').trim().replace(/\s+/g, ' ');
    if (!cleaned) {
      return { valid: false, value: '', error: 'Informe o nome da sua empresa ou comércio.' };
    }
    if (cleaned.length < 2) {
      return { valid: false, value: cleaned, error: 'O nome da empresa deve ter pelo menos 2 caracteres.' };
    }
    if (cleaned.length > 120) {
      return { valid: false, value: cleaned, error: 'O nome da empresa deve ter no máximo 120 caracteres.' };
    }
    return { valid: true, value: cleaned, error: '' };
  }

  function validateCpfField(value, otherDocDigits) {
    const digits = onlyDigits(value);
    const hasOther = Boolean(onlyDigits(otherDocDigits));
    if (!digits) {
      if (hasOther) return { valid: true, empty: true, digits: '', error: '' };
      return { valid: false, empty: true, digits: '', error: 'Informe o CPF ou CNPJ.' };
    }
    if (digits.length < 11) {
      return { valid: false, empty: false, digits, error: 'CPF incompleto (11 dígitos).' };
    }
    if (!validateCpf(digits)) {
      return { valid: false, empty: false, digits, error: 'CPF inválido.' };
    }
    return { valid: true, empty: false, digits, error: '' };
  }

  function validateCnpjField(value, otherDocDigits) {
    const digits = onlyDigits(value);
    const hasOther = Boolean(onlyDigits(otherDocDigits));
    if (!digits) {
      if (hasOther) return { valid: true, empty: true, digits: '', error: '' };
      return { valid: false, empty: true, digits: '', error: 'Informe o CNPJ ou CPF.' };
    }
    if (digits.length < 14) {
      return { valid: false, empty: false, digits, error: 'CNPJ incompleto (14 dígitos).' };
    }
    if (!validateCnpj(digits)) {
      return { valid: false, empty: false, digits, error: 'CNPJ inválido.' };
    }
    return { valid: true, empty: false, digits, error: '' };
  }

  function validateTerms(checked) {
    if (!checked) {
      return { valid: false, error: 'É necessário concordar com os Termos de Uso e a Política de Privacidade.' };
    }
    return { valid: true, error: '' };
  }

  const Validators = {
    onlyDigits,
    formatCpf,
    formatCnpj,
    formatCpfCnpj,
    formatPhone,
    formatContactInput,
    detectContactType,
    detectDocumentType,
    validateFullName,
    validateCpf,
    validateCnpj,
    validateCpfOrCnpj,
    validateCpfField,
    validateCnpjField,
    validateCompanyName,
    validateEmail,
    validatePhone,
    validateContact,
    validateLoginIdentifier,
    evaluatePasswordStrength,
    validatePassword,
    validateTerms
  };

  globalScope.AtylusCadastroValidators = Validators;

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = Validators;
  }

  /* ========================================================================
     3. CONTROLADOR DA INTERFACE (BROWSER)
     ======================================================================== */
  if (typeof document === 'undefined') {
    return;
  }

  function bootstrapCadastro() {
    initCadastroModal();
    initPasswordToggles();
    initRegistrationForm();
    initLoginAndRecoveryPanel();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootstrapCadastro);
  } else {
    bootstrapCadastro();
  }

  function closeMobileDrawerIfOpen() {
    const drawer = document.querySelector('.mobile-nav-drawer');
    const overlay = document.querySelector('.mobile-overlay');
    if (drawer && drawer.classList.contains('active')) {
      drawer.classList.remove('active');
      if (overlay) overlay.classList.remove('active');
    }
  }

  function initCadastroModal() {
    const cadastroModal = document.getElementById('modal-cadastro');
    if (!cadastroModal) return;

    const openTriggers = document.querySelectorAll('[data-open-cadastro]');
    openTriggers.forEach((trigger) => {
      trigger.addEventListener('click', (e) => {
        e.preventDefault();
        closeMobileDrawerIfOpen();

        cadastroModal.classList.add('active');
        document.body.style.overflow = 'hidden';

        const fullNameInput = document.getElementById('fullName');
        if (fullNameInput) setTimeout(() => fullNameInput.focus(), 60);
      });
    });

    // Garante que fechar Termos/Privacidade sobrepostos mantém o scroll travado enquanto o modal principal estiver aberto
    ['modal-termos', 'modal-privacidade'].forEach((subModalId) => {
      const subModal = document.getElementById(subModalId);
      if (!subModal) return;
      subModal.addEventListener('click', () => {
        setTimeout(() => {
          if (cadastroModal.classList.contains('active')) {
            document.body.style.overflow = 'hidden';
          }
        }, 0);
      });
    });
  }

  function initPasswordToggles() {
    const toggleButtons = document.querySelectorAll('[data-toggle-password]');
    toggleButtons.forEach((btn) => {
      btn.addEventListener('click', () => {
        const targetId = btn.getAttribute('data-toggle-password');
        const input = document.getElementById(targetId);
        if (!input) return;

        const isHidden = input.type === 'password';
        input.type = isHidden ? 'text' : 'password';
        btn.setAttribute('aria-pressed', isHidden ? 'true' : 'false');
        btn.setAttribute('aria-label', isHidden ? 'Ocultar senha' : 'Visualizar senha');

        const eyeOpen = btn.querySelector('.icon-eye-open');
        const eyeClosed = btn.querySelector('.icon-eye-closed');
        if (eyeOpen && eyeClosed) {
          eyeOpen.style.display = isHidden ? 'none' : 'block';
          eyeClosed.style.display = isHidden ? 'block' : 'none';
        }
      });
    });
  }

  function setFieldState(fieldWrapper, errorEl, isValid, errorMsg) {
    if (!fieldWrapper) return;
    fieldWrapper.classList.remove('is-invalid', 'is-valid');

    if (errorMsg) {
      fieldWrapper.classList.add('is-invalid');
      if (errorEl) errorEl.textContent = errorMsg;
    } else if (isValid) {
      fieldWrapper.classList.add('is-valid');
      if (errorEl) errorEl.textContent = '';
    } else if (errorEl) {
      errorEl.textContent = '';
    }
  }

  function showBannerAlert(alertEl, type, title, message, showLoginShortcut) {
    if (!alertEl) return;
    alertEl.className = `form-alert is-visible form-alert--${type}`;
    const titleEl = alertEl.querySelector('.form-alert-title');
    const msgEl = alertEl.querySelector('.form-alert-message');
    const loginShortcutEl = alertEl.querySelector('.form-alert-login-btn');

    if (titleEl) titleEl.textContent = title;
    if (msgEl) msgEl.textContent = message;
    if (loginShortcutEl) {
      loginShortcutEl.style.display = showLoginShortcut ? 'inline-block' : 'none';
    }
  }

  function hideBannerAlert(alertEl) {
    if (!alertEl) return;
    alertEl.className = 'form-alert';
  }

  async function postJsonWithTimeout(url, bodyPayload, timeoutMs) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetch(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Accept': 'application/json'
        },
        body: JSON.stringify(bodyPayload),
        signal: controller.signal
      });

      let data = null;
      const contentType = response.headers.get('content-type') || '';
      if (contentType.includes('application/json')) {
        data = await response.json().catch(() => null);
      }
      return { response, data };
    } finally {
      clearTimeout(timer);
    }
  }

  function switchLeftPaneView(viewId) {
    const views = ['loginMainView', 'forgotPasswordView', 'loginSuccessView'];
    views.forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.classList.toggle('is-active', id === viewId);
    });
  }

  function focusLoginInput(prefillValue) {
    const cadastroModal = document.getElementById('modal-cadastro');
    if (cadastroModal && !cadastroModal.classList.contains('active')) {
      cadastroModal.classList.add('active');
      document.body.style.overflow = 'hidden';
    }
    switchLeftPaneView('loginMainView');

    const loginIdentifier = document.getElementById('loginIdentifier');
    const loginPassword = document.getElementById('loginPassword');
    if (loginIdentifier) {
      if (prefillValue) {
        loginIdentifier.value = prefillValue;
        if (loginPassword) {
          setTimeout(() => loginPassword.focus(), 60);
          return;
        }
      }
      loginIdentifier.scrollIntoView({ behavior: 'smooth', block: 'center' });
      setTimeout(() => loginIdentifier.focus(), 60);
    }
  }

  /* ========================================================================
     4. FORMULÁRIO DE CADASTRO (PAINEL DIREITO AZUL)
     ======================================================================== */
  function initRegistrationForm() {
    const form = document.getElementById('cadastroForm');
    if (!form) return;

    const fields = {
      fullName: document.getElementById('fullName'),
      contact: document.getElementById('contact'),
      password: document.getElementById('password'),
      companyName: document.getElementById('companyName'),
      cpf: document.getElementById('cpf'),
      cnpj: document.getElementById('cnpj'),
      acceptTerms: document.getElementById('acceptTerms')
    };

    const wrappers = {};
    const errors = {};
    Object.keys(fields).forEach((key) => {
      if (fields[key]) {
        wrappers[key] = fields[key].closest('.split-field');
        errors[key] = document.getElementById(`${key}Error`);
      }
    });

    const contactTypeBadge = document.getElementById('contactTypeBadge');
    const strengthWrap = document.getElementById('passwordStrengthWrap');
    const strengthText = document.getElementById('passwordStrengthText');
    const formAlert = document.getElementById('cadastroFormAlert');
    const submitBtn = document.getElementById('cadastroSubmitBtn');
    const submitBtnText = document.getElementById('cadastroSubmitBtnText');
    const formContainer = document.getElementById('cadastroFormContainer');
    const successCard = document.getElementById('cadastroSuccessCard');
    const successFocusLoginBtn = document.getElementById('successFocusLoginBtn');
    const registerAnotherBtn = document.getElementById('registerAnotherBtn');

    const touched = {};
    const duplicateConflicts = { contact: '', cpf: '', cnpj: '' };
    let isSubmitting = false;
    let lastRegisteredContact = '';

    function updateContactBadge(val) {
      if (!contactTypeBadge) return;
      const type = detectContactType(val);
      if (!type) {
        contactTypeBadge.classList.add('is-hidden');
        contactTypeBadge.textContent = '';
      } else {
        contactTypeBadge.classList.remove('is-hidden');
        contactTypeBadge.textContent = type === 'email' ? 'E-mail' : 'Celular';
      }
    }

    function updateStrengthMeter(val) {
      if (!strengthWrap || !strengthText) return;
      const evaluation = evaluatePasswordStrength(val);
      strengthWrap.classList.toggle('is-visible', Boolean(val && val.length > 0));
      strengthWrap.setAttribute('data-strength', evaluation.level);
      strengthText.textContent = evaluation.label;
    }

    function validateSingleField(key, forceShow = false) {
      const el = fields[key];
      if (!el) return true;
      const shouldShow = forceShow || Boolean(touched[key]);

      let result = { valid: true, error: '' };
      switch (key) {
        case 'fullName':
          result = validateFullName(el.value);
          break;
        case 'contact':
          result = validateContact(el.value);
          if (result.valid && duplicateConflicts.contact) {
            result = { valid: false, error: duplicateConflicts.contact };
          }
          break;
        case 'password':
          result = validatePassword(el.value);
          break;
        case 'companyName':
          result = validateCompanyName(el.value);
          break;
        case 'cpf':
          result = validateCpfField(el.value, fields.cnpj ? fields.cnpj.value : '');
          if (result.valid && !result.empty && duplicateConflicts.cpf) {
            result = { valid: false, error: duplicateConflicts.cpf };
          }
          break;
        case 'cnpj':
          result = validateCnpjField(el.value, fields.cpf ? fields.cpf.value : '');
          if (result.valid && !result.empty && duplicateConflicts.cnpj) {
            result = { valid: false, error: duplicateConflicts.cnpj };
          }
          break;
        case 'acceptTerms':
          result = validateTerms(el.checked);
          break;
        default:
          break;
      }

      if (shouldShow) {
        const markValid = result.valid && !result.empty;
        setFieldState(wrappers[key], errors[key], markValid, result.error);
      } else if (result.valid && !result.empty && (el.type === 'checkbox' ? el.checked : el.value)) {
        setFieldState(wrappers[key], errors[key], true, '');
      }
      return result.valid;
    }

    async function checkBackendDuplicate(fieldKey, rawValue) {
      const resolved = resolveEndpoint('checkDuplicateEndpoint', '/api/users/check-availability');
      if (!resolved.url) return;

      let payload;
      if (fieldKey === 'contact') {
        const check = validateContact(rawValue);
        if (!check.valid) return;
        payload = { field: check.type, value: check.normalized };
      } else if (fieldKey === 'cpf' || fieldKey === 'cnpj') {
        const digits = onlyDigits(rawValue);
        if (!digits) return;
        payload = { field: fieldKey, value: digits };
      } else {
        return;
      }

      try {
        const cfg = getApiConfig();
        const { response, data } = await postJsonWithTimeout(resolved.url, payload, cfg.timeoutMs);
        if (response.status === 409 || (data && data.available === false)) {
          const defaultMsgs = {
            contact: payload.field === 'email' ? 'Este e-mail já está cadastrado.' : 'Este celular já está cadastrado.',
            cpf: 'Este CPF já está cadastrado.',
            cnpj: 'Este CNPJ já está cadastrado.'
          };
          duplicateConflicts[fieldKey] = (data && data.message) || defaultMsgs[fieldKey];
          validateSingleField(fieldKey, true);
        } else if (response.ok) {
          duplicateConflicts[fieldKey] = '';
        }
      } catch (_) {
        // Pré-checagem silenciosa: servidor validará novamente no envio.
      }
    }

    if (fields.fullName) {
      fields.fullName.addEventListener('input', () => {
        if (touched.fullName) validateSingleField('fullName', true);
      });
      fields.fullName.addEventListener('blur', () => {
        touched.fullName = true;
        validateSingleField('fullName', true);
      });
    }

    if (fields.companyName) {
      fields.companyName.addEventListener('input', () => {
        if (touched.companyName) validateSingleField('companyName', true);
      });
      fields.companyName.addEventListener('blur', () => {
        touched.companyName = true;
        validateSingleField('companyName', true);
      });
    }

    if (fields.cpf) {
      fields.cpf.addEventListener('input', (e) => {
        duplicateConflicts.cpf = '';
        e.target.value = formatCpf(e.target.value);
        if (touched.cpf) validateSingleField('cpf', true);
        if (fields.cnpj && !onlyDigits(fields.cnpj.value) && onlyDigits(e.target.value).length === 11) {
          validateSingleField('cnpj', true);
        }
      });
      fields.cpf.addEventListener('blur', () => {
        if (onlyDigits(fields.cpf.value) || (fields.cnpj && touched.cnpj)) {
          touched.cpf = true;
          if (validateSingleField('cpf', true) && onlyDigits(fields.cpf.value)) {
            checkBackendDuplicate('cpf', fields.cpf.value);
          }
        }
      });
    }

    if (fields.cnpj) {
      fields.cnpj.addEventListener('input', (e) => {
        duplicateConflicts.cnpj = '';
        e.target.value = formatCnpj(e.target.value);
        if (touched.cnpj) validateSingleField('cnpj', true);
        if (fields.cpf && !onlyDigits(fields.cpf.value) && onlyDigits(e.target.value).length === 14) {
          validateSingleField('cpf', true);
        }
      });
      fields.cnpj.addEventListener('blur', () => {
        if (onlyDigits(fields.cnpj.value) || (fields.cpf && touched.cpf)) {
          touched.cnpj = true;
          if (validateSingleField('cnpj', true) && onlyDigits(fields.cnpj.value)) {
            checkBackendDuplicate('cnpj', fields.cnpj.value);
          }
        }
      });
    }

    if (fields.contact) {
      fields.contact.addEventListener('input', (e) => {
        duplicateConflicts.contact = '';
        const formatted = formatContactInput(e.target.value);
        if (formatted !== e.target.value) {
          e.target.value = formatted;
        }
        updateContactBadge(e.target.value);
        if (touched.contact) validateSingleField('contact', true);
      });

      fields.contact.addEventListener('blur', () => {
        touched.contact = true;
        const type = detectContactType(fields.contact.value);
        if (type === 'email') {
          fields.contact.value = fields.contact.value.trim().toLowerCase();
        } else if (type === 'phone') {
          const digits = onlyDigits(fields.contact.value);
          if (digits.length >= 3) fields.contact.value = formatPhone(digits);
        }
        updateContactBadge(fields.contact.value);
        if (validateSingleField('contact', true)) {
          checkBackendDuplicate('contact', fields.contact.value);
        }
      });
    }

    if (fields.password) {
      fields.password.addEventListener('input', (e) => {
        updateStrengthMeter(e.target.value);
        if (touched.password) validateSingleField('password', true);
      });
      fields.password.addEventListener('blur', () => {
        touched.password = true;
        validateSingleField('password', true);
      });
    }

    if (fields.acceptTerms) {
      fields.acceptTerms.addEventListener('change', () => {
        touched.acceptTerms = true;
        validateSingleField('acceptTerms', true);
      });
    }

    function setSubmittingState(loading) {
      isSubmitting = loading;
      if (!submitBtn) return;
      submitBtn.disabled = loading;
      submitBtn.classList.toggle('is-loading', loading);
      if (submitBtnText) {
        submitBtnText.textContent = loading ? 'CADASTRANDO...' : 'CADASTRE-SE';
      }
    }

    function resetRegistrationFormUI() {
      form.reset();
      Object.keys(touched).forEach((k) => delete touched[k]);
      duplicateConflicts.contact = '';
      duplicateConflicts.cpf = '';
      duplicateConflicts.cnpj = '';
      updateContactBadge('');
      updateStrengthMeter('');
      hideBannerAlert(formAlert);
      Object.keys(wrappers).forEach((k) => setFieldState(wrappers[k], errors[k], false, ''));
      if (formContainer) formContainer.style.display = 'block';
      if (successCard) successCard.classList.remove('is-visible');
    }

    function showSuccessConfirmation(summary) {
      lastRegisteredContact = summary.contactDisplay;
      if (formContainer) formContainer.style.display = 'none';
      if (successCard) {
        const setTxt = (id, text) => {
          const el = document.getElementById(id);
          if (el) el.textContent = text;
        };
        setTxt('successUserName', summary.fullName);
        setTxt('successUserContact', summary.contactDisplay);
        setTxt('successUserCompany', summary.companyName);
        const docsList = [];
        if (summary.cpf) docsList.push(`CPF: ${formatCpf(summary.cpf)}`);
        if (summary.cnpj) docsList.push(`CNPJ: ${formatCnpj(summary.cnpj)}`);
        setTxt('successUserDocs', docsList.join(' • '));
        successCard.classList.add('is-visible');
      }
      form.reset();
      Object.keys(touched).forEach((k) => delete touched[k]);
      duplicateConflicts.contact = '';
      duplicateConflicts.cpf = '';
      duplicateConflicts.cnpj = '';
      updateContactBadge('');
      updateStrengthMeter('');
      Object.keys(wrappers).forEach((k) => setFieldState(wrappers[k], errors[k], false, ''));
    }

    if (successFocusLoginBtn) {
      successFocusLoginBtn.addEventListener('click', () => {
        focusLoginInput(lastRegisteredContact);
      });
    }

    if (registerAnotherBtn) {
      registerAnotherBtn.addEventListener('click', () => {
        resetRegistrationFormUI();
        if (fields.fullName) fields.fullName.focus();
      });
    }

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (isSubmitting) return;

      hideBannerAlert(formAlert);

      const orderedKeys = ['fullName', 'contact', 'password', 'companyName', 'cpf', 'cnpj', 'acceptTerms'];
      let firstInvalidField = null;
      let invalidCount = 0;

      orderedKeys.forEach((key) => {
        touched[key] = true;
        const ok = validateSingleField(key, true);
        if (!ok) {
          invalidCount++;
          if (!firstInvalidField && fields[key]) {
            firstInvalidField = fields[key];
          }
        }
      });

      if (invalidCount > 0) {
        showBannerAlert(
          formAlert,
          'error',
          'Revise os campos destacados',
          `Encontramos ${invalidCount === 1 ? '1 campo que precisa' : `${invalidCount} campos que precisam`} de atenção antes de concluir.`,
          Boolean(duplicateConflicts.contact || duplicateConflicts.cpf || duplicateConflicts.cnpj)
        );
        if (firstInvalidField) firstInvalidField.focus();
        return;
      }

      const nameCheck = validateFullName(fields.fullName.value);
      const contactCheck = validateContact(fields.contact.value);
      const companyCheck = validateCompanyName(fields.companyName.value);
      const cpfDigits = fields.cpf ? onlyDigits(fields.cpf.value) : '';
      const cnpjDigits = fields.cnpj ? onlyDigits(fields.cnpj.value) : '';

      const resolved = resolveEndpoint('registerEndpoint', '/api/users/register');
      if (!resolved.url) {
        showBannerAlert(
          formAlert,
          'warning',
          'Dados validados — conecte o servidor para salvar',
          'Todos os campos foram validados com sucesso. Inicie o servidor local (node serve.js) ou configure ATYLUS_API_CONFIG para registrar sua conta com segurança.',
          false
        );
        return;
      }

      const payload = {
        fullName: nameCheck.value,
        contact: contactCheck.normalized,
        contactType: contactCheck.type,
        email: contactCheck.type === 'email' ? contactCheck.normalized : '',
        phone: contactCheck.type === 'phone' ? contactCheck.normalized : '',
        companyName: companyCheck.value,
        cpf: cpfDigits,
        cnpj: cnpjDigits,
        document: cnpjDigits || cpfDigits,
        documentType: cnpjDigits ? 'CNPJ' : 'CPF',
        password: fields.password.value,
        acceptedTerms: true,
        acceptedTermsAt: new Date().toISOString()
      };

      setSubmittingState(true);
      try {
        const cfg = getApiConfig();
        const { response, data } = await postJsonWithTimeout(resolved.url, payload, cfg.timeoutMs);

        if (response.ok && (!data || data.success !== false)) {
          showSuccessConfirmation({
            fullName: payload.fullName,
            contactDisplay: contactCheck.display,
            companyName: payload.companyName,
            cpf: payload.cpf,
            cnpj: payload.cnpj
          });
          return;
        }

        if ((response.status === 404 || response.status === 405) && !resolved.isExplicit) {
          showBannerAlert(
            formAlert,
            'warning',
            'Dados validados — ambiente estático',
            'Seus dados foram validados! Como este servidor é apenas estático e não possui rota /api conectada, execute "node serve.js" ou configure ATYLUS_API_CONFIG.',
            false
          );
          return;
        }

        if (response.status === 409) {
          const code = (data && (data.code || data.field) || '').toString().toLowerCase();
          const serverMsg = (data && data.message) || 'Já existe um usuário cadastrado com esses dados.';
          if (code === 'cpf') {
            duplicateConflicts.cpf = serverMsg;
            validateSingleField('cpf', true);
            if (fields.cpf) fields.cpf.focus();
          } else if (code === 'cnpj') {
            duplicateConflicts.cnpj = serverMsg;
            validateSingleField('cnpj', true);
            if (fields.cnpj) fields.cnpj.focus();
          } else {
            duplicateConflicts.contact = serverMsg;
            validateSingleField('contact', true);
            if (fields.contact) fields.contact.focus();
          }
          showBannerAlert(
            formAlert,
            'error',
            'Cadastro já existente',
            serverMsg,
            true
          );
          return;
        }

        if ((response.status === 400 || response.status === 422) && data && data.errors && typeof data.errors === 'object') {
          Object.keys(data.errors).forEach((fieldKey) => {
            if (wrappers[fieldKey] && errors[fieldKey]) {
              setFieldState(wrappers[fieldKey], errors[fieldKey], false, String(data.errors[fieldKey]));
            }
          });
          showBannerAlert(
            formAlert,
            'error',
            'Não foi possível concluir o cadastro',
            data.message || 'Revise os campos sinalizados e tente novamente.',
            false
          );
          return;
        }

        showBannerAlert(
          formAlert,
          'error',
          'Erro ao processar o cadastro',
          (data && data.message) || 'O servidor retornou um erro inesperado. Tente novamente.',
          false
        );
      } catch (err) {
        const isTimeout = err && err.name === 'AbortError';
        showBannerAlert(
          formAlert,
          'error',
          isTimeout ? 'Tempo de resposta excedido' : 'Falha de comunicação com o servidor',
          isTimeout
            ? 'O servidor demorou para responder. Verifique sua conexão e tente novamente.'
            : 'Não foi possível conectar ao servidor de cadastro. Verifique se o servidor está ativo.',
          false
        );
      } finally {
        setSubmittingState(false);
      }
    });
  }

  /* ========================================================================
     5. PAINEL ESQUERDO (LOGIN, GOOGLE, ESQUECEU SUA SENHA)
     ======================================================================== */
  function initLoginAndRecoveryPanel() {
    const loginForm = document.getElementById('loginModalForm');
    const googleBtn = document.getElementById('googleLoginBtn');
    const openForgotBtn = document.getElementById('openForgotPasswordBtn');
    const backToLoginBtn = document.getElementById('backToLoginBtn');
    const forgotForm = document.getElementById('forgotPasswordForm');
    const logoutDemoBtn = document.getElementById('logoutDemoBtn');

    const identifierInput = document.getElementById('loginIdentifier');
    const passwordInput = document.getElementById('loginPassword');
    const identifierError = document.getElementById('loginIdentifierError');
    const passwordError = document.getElementById('loginPasswordError');
    const loginAlert = document.getElementById('loginModalAlert');
    const loginSubmitBtn = document.getElementById('loginSubmitBtn');
    const loginSubmitBtnText = document.getElementById('loginSubmitBtnText');
    const loginSuccessUserLabel = document.getElementById('loginSuccessUserLabel');

    const forgotIdentifier = document.getElementById('forgotIdentifier');
    const forgotIdentifierError = document.getElementById('forgotIdentifierError');
    const forgotAlert = document.getElementById('forgotAlert');
    const forgotSubmitBtn = document.getElementById('forgotSubmitBtn');
    const forgotSubmitBtnText = document.getElementById('forgotSubmitBtnText');

    // Triggers externos [data-open-login]
    const openLoginTriggers = document.querySelectorAll('[data-open-login]');
    openLoginTriggers.forEach((trigger) => {
      trigger.addEventListener('click', (e) => {
        e.preventDefault();
        closeMobileDrawerIfOpen();
        hideBannerAlert(loginAlert);
        focusLoginInput();
      });
    });

    // Botão Google
    if (googleBtn) {
      googleBtn.addEventListener('click', () => {
        hideBannerAlert(loginAlert);
        const cfg = getApiConfig();
        const oauthUrl = (cfg.googleAuthUrl || '').trim();
        if (oauthUrl) {
          window.location.href = oauthUrl;
          return;
        }
        showBannerAlert(
          loginAlert,
          'info',
          'Login com Google disponível via OAuth',
          'Conecte seu Client ID / rota OAuth em ATYLUS_API_CONFIG.googleAuthUrl para autenticar com 1 clique, ou entre abaixo com seu e-mail e senha.',
          false
        );
        if (identifierInput) identifierInput.focus();
      });
    }

    // Troca para tela "Esqueceu sua senha?"
    if (openForgotBtn) {
      openForgotBtn.addEventListener('click', () => {
        hideBannerAlert(forgotAlert);
        if (forgotIdentifier && identifierInput && identifierInput.value.trim()) {
          forgotIdentifier.value = identifierInput.value.trim();
        }
        switchLeftPaneView('forgotPasswordView');
        if (forgotIdentifier) setTimeout(() => forgotIdentifier.focus(), 50);
      });
    }

    // Volta para login principal
    if (backToLoginBtn) {
      backToLoginBtn.addEventListener('click', () => {
        hideBannerAlert(loginAlert);
        switchLeftPaneView('loginMainView');
        if (identifierInput) setTimeout(() => identifierInput.focus(), 50);
      });
    }

    // Sair / Trocar conta
    if (logoutDemoBtn) {
      logoutDemoBtn.addEventListener('click', () => {
        if (loginForm) loginForm.reset();
        hideBannerAlert(loginAlert);
        switchLeftPaneView('loginMainView');
        if (identifierInput) setTimeout(() => identifierInput.focus(), 50);
      });
    }

    // Submissão do formulário de Login
    if (loginForm) {
      loginForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        hideBannerAlert(loginAlert);

        const rawId = identifierInput ? identifierInput.value.trim() : '';
        const pwd = passwordInput ? passwordInput.value : '';

        const idCheck = validateLoginIdentifier(rawId);
        const pwdValid = Boolean(pwd && pwd.trim());

        const idWrapper = identifierInput ? identifierInput.closest('.split-field') : null;
        const pwdWrapper = passwordInput ? passwordInput.closest('.split-field') : null;
        setFieldState(idWrapper, identifierError, idCheck.valid, idCheck.error);
        setFieldState(pwdWrapper, passwordError, pwdValid, pwdValid ? '' : 'Informe sua senha.');

        if (!idCheck.valid || !pwdValid) {
          if (!idCheck.valid && identifierInput) identifierInput.focus();
          else if (passwordInput) passwordInput.focus();
          return;
        }

        const resolved = resolveEndpoint('loginEndpoint', '/api/auth/login');
        if (!resolved.url) {
          showBannerAlert(
            loginAlert,
            'warning',
            'Acesso aguardando servidor conectado',
            'Os dados de login foram validados. Inicie "node serve.js" ou configure ATYLUS_API_CONFIG para autenticar.',
            false
          );
          return;
        }

        if (loginSubmitBtn) {
          loginSubmitBtn.disabled = true;
          loginSubmitBtn.classList.add('is-loading');
        }
        if (loginSubmitBtnText) loginSubmitBtnText.textContent = 'Entrando...';

        try {
          const cfg = getApiConfig();
          const { response, data } = await postJsonWithTimeout(
            resolved.url,
            { identifier: idCheck.normalized, password: pwd },
            cfg.timeoutMs
          );

          if (response.ok && (!data || data.success !== false)) {
            if (data && data.redirectUrl) {
              window.location.href = data.redirectUrl;
              return;
            }
            const userLabel = (data && data.user && (data.user.fullName || data.user.contact)) || rawId;
            if (loginSuccessUserLabel) loginSuccessUserLabel.textContent = userLabel;
            switchLeftPaneView('loginSuccessView');
            return;
          }

          if ((response.status === 404 || response.status === 405) && !resolved.isExplicit) {
            showBannerAlert(
              loginAlert,
              'warning',
              'Ambiente estático sem API ativa',
              'Para autenticar usuários localmente, execute "node serve.js" ou configure ATYLUS_API_CONFIG.',
              false
            );
            return;
          }

          showBannerAlert(
            loginAlert,
            'error',
            'Não foi possível acessar',
            (data && data.message) || 'Usuário/e-mail ou senha inválidos.',
            false
          );
        } catch (_) {
          showBannerAlert(
            loginAlert,
            'error',
            'Erro de comunicação',
            'Não foi possível conectar ao servidor de autenticação.',
            false
          );
        } finally {
          if (loginSubmitBtn) {
            loginSubmitBtn.disabled = false;
            loginSubmitBtn.classList.remove('is-loading');
          }
          if (loginSubmitBtnText) loginSubmitBtnText.textContent = 'Entrar';
        }
      });
    }

    // Submissão do formulário "Esqueceu sua senha?"
    if (forgotForm) {
      forgotForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        hideBannerAlert(forgotAlert);

        const rawId = forgotIdentifier ? forgotIdentifier.value.trim() : '';
        const idCheck = validateLoginIdentifier(rawId);
        const wrapper = forgotIdentifier ? forgotIdentifier.closest('.split-field') : null;
        setFieldState(wrapper, forgotIdentifierError, idCheck.valid, idCheck.error);

        if (!idCheck.valid) {
          if (forgotIdentifier) forgotIdentifier.focus();
          return;
        }

        const resolved = resolveEndpoint('forgotPasswordEndpoint', '/api/auth/forgot-password');
        if (!resolved.url) {
          showBannerAlert(
            forgotAlert,
            'info',
            'Solicitação validada',
            'Em ambiente estático sem servidor de e-mail, fale com nosso suporte no WhatsApp (21) 97315-8363 ou inicie "node serve.js".',
            false
          );
          return;
        }

        if (forgotSubmitBtn) {
          forgotSubmitBtn.disabled = true;
          forgotSubmitBtn.classList.add('is-loading');
        }
        if (forgotSubmitBtnText) forgotSubmitBtnText.textContent = 'Enviando...';

        try {
          const cfg = getApiConfig();
          const { response, data } = await postJsonWithTimeout(
            resolved.url,
            { identifier: idCheck.normalized },
            cfg.timeoutMs
          );

          if (response.ok && (!data || data.success !== false)) {
            showBannerAlert(
              forgotAlert,
              'success',
              'Instruções enviadas',
              (data && data.message) || 'Se encontrarmos uma conta com este contato, enviaremos as orientações de recuperação.',
              false
            );
            return;
          }

          if ((response.status === 404 || response.status === 405) && !resolved.isExplicit) {
            showBannerAlert(
              forgotAlert,
              'info',
              'Suporte direto no WhatsApp',
              'Este ambiente estático não envia e-mails. Para redefinir seu acesso, chame no WhatsApp (21) 97315-8363.',
              false
            );
            return;
          }

          showBannerAlert(
            forgotAlert,
            'error',
            'Não foi possível enviar',
            (data && data.message) || 'Tente novamente em alguns instantes.',
            false
          );
        } catch (_) {
          showBannerAlert(
            forgotAlert,
            'error',
            'Erro de comunicação',
            'Não foi possível conectar ao servidor. Tente novamente em instantes.',
            false
          );
        } finally {
          if (forgotSubmitBtn) {
            forgotSubmitBtn.disabled = false;
            forgotSubmitBtn.classList.remove('is-loading');
          }
          if (forgotSubmitBtnText) forgotSubmitBtnText.textContent = 'Enviar recuperação';
        }
      });
    }
  }
})(typeof window !== 'undefined' ? window : globalThis);
