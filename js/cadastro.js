/**
 * Atylus PDV — Cadastro de Usuários
 * Validação, máscaras, UX de senha, modais e contrato preparado para backend.
 *
 * Segurança:
 * - Senhas nunca são armazenadas em localStorage, sessionStorage, cookies ou URL.
 * - Nenhuma simulação de cadastro concluído ocorre sem resposta real do backend.
 * - O backend deve aplicar hash seguro (ex.: Argon2id ou bcrypt) antes de persistir a senha.
 */

(function (globalScope) {
  'use strict';

  const DEFAULT_API_CONFIG = {
    apiBaseUrl: '',
    registerEndpoint: '',
    checkDuplicateEndpoint: '',
    loginEndpoint: '',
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
      return explicit.trim();
    }
    if (cfg.apiBaseUrl && typeof cfg.apiBaseUrl === 'string' && cfg.apiBaseUrl.trim()) {
      return cfg.apiBaseUrl.trim().replace(/\/+$/, '') + defaultPath;
    }
    return '';
  }

  /* ========================================================================
     1. MÁSCARAS E FORMATAÇÃO
     ======================================================================== */
  function onlyDigits(value) {
    return String(value || '').replace(/\D/g, '');
  }

  function formatCpfCnpj(value) {
    const digits = onlyDigits(value).slice(0, 14);
    if (!digits) return '';

    if (digits.length <= 11) {
      let formatted = digits.replace(/(\d{3})(\d)/, '$1.$2');
      formatted = formatted.replace(/(\d{3})(\d)/, '$1.$2');
      formatted = formatted.replace(/(\d{3})(\d{1,2})$/, '$1-$2');
      return formatted;
    }

    let formatted = digits.replace(/^(\d{2})(\d)/, '$1.$2');
    formatted = formatted.replace(/^(\d{2})\.(\d{3})(\d)/, '$1.$2.$3');
    formatted = formatted.replace(/\.(\d{3})(\d)/, '.$1/$2');
    formatted = formatted.replace(/(\d{4})(\d)/, '$1-$2');
    return formatted;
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
      return { valid: false, value: cleaned, error: 'Informe seu nome completo (nome e sobrenome).' };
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
      return { valid: false, type: 'CPF', digits, error: 'CPF incompleto. Informe 11 dígitos (ou 14 para CNPJ).' };
    }
    return { valid: false, type: 'CNPJ', digits, error: 'CNPJ incompleto. Informe os 14 dígitos do CNPJ.' };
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
      return { valid: false, digits: '', error: 'Informe seu telefone ou WhatsApp.' };
    }
    if (digits.length < 10 || digits.length > 11) {
      return { valid: false, digits, error: 'Informe um telefone/WhatsApp válido com DDD.' };
    }
    if (/^(\d)\1+$/.test(digits)) {
      return { valid: false, digits, error: 'Telefone/WhatsApp inválido.' };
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

  function validateConfirmPassword(password, confirmPassword) {
    const pwd = String(password || '');
    const confirm = String(confirmPassword || '');
    if (!confirm) {
      return { valid: false, error: 'Confirme a sua senha.' };
    }
    if (pwd !== confirm) {
      return { valid: false, error: 'As senhas não coincidem.' };
    }
    return { valid: true, error: '' };
  }

  function validateTerms(checked) {
    if (!checked) {
      return { valid: false, error: 'É necessário aceitar os Termos de Uso e a Política de Privacidade.' };
    }
    return { valid: true, error: '' };
  }

  const Validators = {
    onlyDigits,
    formatCpfCnpj,
    formatPhone,
    detectDocumentType,
    validateFullName,
    validateCpf,
    validateCnpj,
    validateCpfOrCnpj,
    validateEmail,
    validatePhone,
    validateCompanyName,
    evaluatePasswordStrength,
    validatePassword,
    validateConfirmPassword,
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
    initRegistrationPage();
    initLoginModal();
    initPasswordToggles();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootstrapCadastro);
  } else {
    bootstrapCadastro();
  }

  function initCadastroModal() {
    const cadastroModal = document.getElementById('modal-cadastro');
    if (!cadastroModal) return;

    const openTriggers = document.querySelectorAll('[data-open-cadastro]');
    openTriggers.forEach((trigger) => {
      trigger.addEventListener('click', (e) => {
        e.preventDefault();

        const drawer = document.querySelector('.mobile-nav-drawer');
        const overlay = document.querySelector('.mobile-overlay');
        if (drawer && drawer.classList.contains('active')) {
          drawer.classList.remove('active');
          if (overlay) overlay.classList.remove('active');
        }

        const loginModal = document.getElementById('modal-login');
        if (loginModal && loginModal.classList.contains('active')) {
          loginModal.classList.remove('active');
        }

        cadastroModal.classList.add('active');
        document.body.style.overflow = 'hidden';

        const fullNameInput = document.getElementById('fullName');
        if (fullNameInput) setTimeout(() => fullNameInput.focus(), 60);
      });
    });

    // Preserva o bloqueio de scroll do modal de cadastro ao fechar Termos/Privacidade sobrepostos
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

  function initRegistrationPage() {
    const form = document.getElementById('cadastroForm');
    if (!form) return;

    const fields = {
      fullName: document.getElementById('fullName'),
      document: document.getElementById('document'),
      email: document.getElementById('email'),
      phone: document.getElementById('phone'),
      companyName: document.getElementById('companyName'),
      password: document.getElementById('password'),
      confirmPassword: document.getElementById('confirmPassword'),
      acceptTerms: document.getElementById('acceptTerms')
    };

    const wrappers = {};
    const errors = {};
    Object.keys(fields).forEach((key) => {
      if (fields[key]) {
        wrappers[key] = fields[key].closest('.cadastro-field');
        errors[key] = document.getElementById(`${key}Error`);
      }
    });

    const docTypeBadge = document.getElementById('docTypeBadge');
    const strengthWrap = document.getElementById('passwordStrengthWrap');
    const strengthText = document.getElementById('passwordStrengthText');
    const formAlert = document.getElementById('cadastroFormAlert');
    const submitBtn = document.getElementById('cadastroSubmitBtn');
    const submitBtnText = document.getElementById('cadastroSubmitBtnText');
    const formContainer = document.getElementById('cadastroFormContainer');
    const successCard = document.getElementById('cadastroSuccessCard');

    const touched = {};
    const duplicateConflicts = { email: '', document: '' };
    let isSubmitting = false;

    function updateDocBadge(val) {
      if (!docTypeBadge) return;
      const docType = detectDocumentType(val);
      if (!docType) {
        docTypeBadge.classList.add('is-hidden');
        docTypeBadge.textContent = '';
      } else {
        docTypeBadge.classList.remove('is-hidden');
        docTypeBadge.textContent = docType;
      }
    }

    function updateStrengthMeter(val) {
      if (!strengthWrap || !strengthText) return;
      const evaluation = evaluatePasswordStrength(val);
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
        case 'document':
          result = validateCpfOrCnpj(el.value);
          if (result.valid && duplicateConflicts.document) {
            result = { valid: false, error: duplicateConflicts.document };
          }
          break;
        case 'email':
          result = validateEmail(el.value);
          if (result.valid && duplicateConflicts.email) {
            result = { valid: false, error: duplicateConflicts.email };
          }
          break;
        case 'phone':
          result = validatePhone(el.value);
          break;
        case 'companyName':
          result = validateCompanyName(el.value);
          break;
        case 'password':
          result = validatePassword(el.value);
          break;
        case 'confirmPassword':
          result = validateConfirmPassword(fields.password.value, el.value);
          break;
        case 'acceptTerms':
          result = validateTerms(el.checked);
          break;
        default:
          break;
      }

      if (shouldShow) {
        setFieldState(wrappers[key], errors[key], result.valid, result.error);
      } else if (result.valid && el.value) {
        setFieldState(wrappers[key], errors[key], true, '');
      }
      return result.valid;
    }

    async function checkBackendDuplicate(fieldKey, rawValue) {
      const endpoint = resolveEndpoint('checkDuplicateEndpoint', '/api/users/check-availability');
      if (!endpoint) return;

      try {
        const cfg = getApiConfig();
        const payload = fieldKey === 'document'
          ? { field: 'document', value: onlyDigits(rawValue) }
          : { field: 'email', value: String(rawValue || '').trim().toLowerCase() };

        const { response, data } = await postJsonWithTimeout(endpoint, payload, cfg.timeoutMs);
        if (response.status === 409 || (data && data.available === false)) {
          const msg = fieldKey === 'document'
            ? 'Este CPF/CNPJ já está cadastrado na plataforma.'
            : 'Este e-mail já está cadastrado na plataforma.';
          duplicateConflicts[fieldKey] = (data && data.message) || msg;
          validateSingleField(fieldKey, true);
        } else if (response.ok) {
          duplicateConflicts[fieldKey] = '';
        }
      } catch (_) {
        // Falha silenciosa na pré-checagem: o backend validará novamente no envio.
      }
    }

    // Máscaras em tempo real
    if (fields.document) {
      fields.document.addEventListener('input', (e) => {
        duplicateConflicts.document = '';
        const masked = formatCpfCnpj(e.target.value);
        e.target.value = masked;
        updateDocBadge(masked);
        if (touched.document) validateSingleField('document', true);
      });

      fields.document.addEventListener('blur', () => {
        touched.document = true;
        if (validateSingleField('document', true)) {
          checkBackendDuplicate('document', fields.document.value);
        }
      });
    }

    if (fields.phone) {
      fields.phone.addEventListener('input', (e) => {
        e.target.value = formatPhone(e.target.value);
        if (touched.phone) validateSingleField('phone', true);
      });

      fields.phone.addEventListener('blur', () => {
        touched.phone = true;
        validateSingleField('phone', true);
      });
    }

    if (fields.email) {
      fields.email.addEventListener('input', () => {
        duplicateConflicts.email = '';
        if (touched.email) validateSingleField('email', true);
      });

      fields.email.addEventListener('blur', () => {
        touched.email = true;
        fields.email.value = fields.email.value.trim().toLowerCase();
        if (validateSingleField('email', true)) {
          checkBackendDuplicate('email', fields.email.value);
        }
      });
    }

    ['fullName', 'companyName'].forEach((key) => {
      if (!fields[key]) return;
      fields[key].addEventListener('input', () => {
        if (touched[key]) validateSingleField(key, true);
      });
      fields[key].addEventListener('blur', () => {
        touched[key] = true;
        validateSingleField(key, true);
      });
    });

    if (fields.password) {
      fields.password.addEventListener('input', (e) => {
        updateStrengthMeter(e.target.value);
        if (touched.password) validateSingleField('password', true);
        if (fields.confirmPassword && (touched.confirmPassword || fields.confirmPassword.value)) {
          validateSingleField('confirmPassword', true);
        }
      });
      fields.password.addEventListener('blur', () => {
        touched.password = true;
        validateSingleField('password', true);
      });
    }

    if (fields.confirmPassword) {
      fields.confirmPassword.addEventListener('input', () => {
        if (touched.confirmPassword || fields.confirmPassword.value.length > 0) {
          touched.confirmPassword = true;
          validateSingleField('confirmPassword', true);
        }
      });
      fields.confirmPassword.addEventListener('blur', () => {
        touched.confirmPassword = true;
        validateSingleField('confirmPassword', true);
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
        submitBtnText.textContent = loading ? 'Enviando cadastro...' : 'Cadastrar usuário';
      }
    }

    function showSuccessConfirmation(summary) {
      if (formContainer) formContainer.style.display = 'none';
      if (successCard) {
        const setTxt = (id, text) => {
          const el = document.getElementById(id);
          if (el) el.textContent = text;
        };
        setTxt('successUserName', summary.fullName);
        setTxt('successUserDoc', formatCpfCnpj(summary.document));
        setTxt('successUserEmail', summary.email);
        setTxt('successUserCompany', summary.companyName);
        successCard.classList.add('is-visible');
        successCard.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
      form.reset();
      updateDocBadge('');
      updateStrengthMeter('');
      Object.keys(wrappers).forEach((k) => setFieldState(wrappers[k], errors[k], false, ''));
    }

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (isSubmitting) return;

      hideBannerAlert(formAlert);

      const orderedKeys = [
        'fullName',
        'document',
        'email',
        'phone',
        'companyName',
        'password',
        'confirmPassword',
        'acceptTerms'
      ];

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
          'Verifique os campos destacados',
          `Encontramos ${invalidCount === 1 ? '1 campo que precisa' : `${invalidCount} campos que precisam`} de atenção antes de concluir seu cadastro.`,
          Boolean(duplicateConflicts.email || duplicateConflicts.document)
        );
        if (firstInvalidField) firstInvalidField.focus();
        return;
      }

      const docCheck = validateCpfOrCnpj(fields.document.value);
      const nameCheck = validateFullName(fields.fullName.value);
      const emailCheck = validateEmail(fields.email.value);
      const phoneCheck = validatePhone(fields.phone.value);
      const companyCheck = validateCompanyName(fields.companyName.value);

      const registerEndpoint = resolveEndpoint('registerEndpoint', '/api/users/register');

      // Sem backend configurado: nunca simular cadastro concluído nem armazenar senha em texto puro
      if (!registerEndpoint) {
        showBannerAlert(
          formAlert,
          'warning',
          'Dados validados — aguardando integração com o backend',
          'Todos os campos obrigatórios e validações foram aprovados. Como este site está rodando sem servidor backend conectado neste ambiente, o cadastro não foi gravado nem simulado. Configure o endpoint da API para concluir cadastros em produção.',
          false
        );
        formAlert.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        return;
      }

      const payload = {
        fullName: nameCheck.value,
        document: docCheck.digits,
        documentType: docCheck.type,
        email: emailCheck.value,
        phone: phoneCheck.digits,
        companyName: companyCheck.value,
        password: fields.password.value,
        acceptedTerms: true,
        acceptedTermsAt: new Date().toISOString()
      };

      setSubmittingState(true);
      try {
        const cfg = getApiConfig();
        const { response, data } = await postJsonWithTimeout(registerEndpoint, payload, cfg.timeoutMs);

        if (response.ok && (!data || data.success !== false)) {
          showSuccessConfirmation({
            fullName: payload.fullName,
            document: payload.document,
            email: payload.email,
            companyName: payload.companyName
          });
          return;
        }

        if (response.status === 409) {
          const code = (data && (data.code || data.field) || '').toString().toLowerCase();
          const serverMsg = (data && data.message) || '';

          if (code.includes('email')) {
            duplicateConflicts.email = serverMsg || 'Este e-mail já está cadastrado.';
            validateSingleField('email', true);
            fields.email.focus();
          } else if (code.includes('doc') || code.includes('cpf') || code.includes('cnpj')) {
            duplicateConflicts.document = serverMsg || 'Este CPF/CNPJ já está cadastrado.';
            validateSingleField('document', true);
            fields.document.focus();
          } else {
            duplicateConflicts.email = 'Verifique se este e-mail já possui cadastro.';
            duplicateConflicts.document = 'Verifique se este CPF/CNPJ já possui cadastro.';
            validateSingleField('email', true);
            validateSingleField('document', true);
          }

          showBannerAlert(
            formAlert,
            'error',
            'Cadastro já existente',
            serverMsg || 'Já existe um usuário cadastrado com este CPF/CNPJ ou e-mail. Você pode acessar sua conta existente.',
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
          (data && data.message) || 'O servidor retornou um erro inesperado. Tente novamente em instantes.',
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
            : 'Não foi possível conectar ao servidor de cadastro. Verifique sua internet ou tente novamente em instantes.',
          false
        );
      } finally {
        setSubmittingState(false);
      }
    });
  }

  function initLoginModal() {
    const loginModal = document.getElementById('modal-login');
    const loginForm = document.getElementById('loginModalForm');
    if (!loginModal || !loginForm) return;

    const identifierInput = document.getElementById('loginIdentifier');
    const passwordInput = document.getElementById('loginPassword');
    const identifierError = document.getElementById('loginIdentifierError');
    const passwordError = document.getElementById('loginPasswordError');
    const loginAlert = document.getElementById('loginModalAlert');
    const loginSubmitBtn = document.getElementById('loginSubmitBtn');

    const openLoginTriggers = document.querySelectorAll('[data-open-login]');
    openLoginTriggers.forEach((trigger) => {
      trigger.addEventListener('click', (e) => {
        e.preventDefault();
        const drawer = document.querySelector('.mobile-nav-drawer');
        const overlay = document.querySelector('.mobile-overlay');
        if (drawer && drawer.classList.contains('active')) {
          drawer.classList.remove('active');
          if (overlay) overlay.classList.remove('active');
        }
        const cadastroModal = document.getElementById('modal-cadastro');
        if (cadastroModal && cadastroModal.classList.contains('active')) {
          cadastroModal.classList.remove('active');
        }
        hideBannerAlert(loginAlert);
        loginModal.classList.add('active');
        document.body.style.overflow = 'hidden';
        if (identifierInput) setTimeout(() => identifierInput.focus(), 50);
      });
    });

    const switchToSignupBtn = document.getElementById('switchToCadastroBtn');
    if (switchToSignupBtn) {
      switchToSignupBtn.addEventListener('click', () => {
        loginModal.classList.remove('active');
        const cadastroModal = document.getElementById('modal-cadastro');
        if (cadastroModal) {
          cadastroModal.classList.add('active');
          document.body.style.overflow = 'hidden';
        } else {
          document.body.style.overflow = '';
        }
        const fullNameInput = document.getElementById('fullName');
        if (fullNameInput) setTimeout(() => fullNameInput.focus(), 50);
      });
    }

    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      hideBannerAlert(loginAlert);

      const rawId = (identifierInput ? identifierInput.value : '').trim();
      const pwd = passwordInput ? passwordInput.value : '';

      let idValid = false;
      let idErrorMsg = '';
      if (!rawId) {
        idErrorMsg = 'Informe seu e-mail, CPF ou CNPJ.';
      } else if (rawId.includes('@')) {
        const emailCheck = validateEmail(rawId);
        idValid = emailCheck.valid;
        idErrorMsg = emailCheck.error;
      } else {
        const docCheck = validateCpfOrCnpj(rawId);
        idValid = docCheck.valid;
        idErrorMsg = docCheck.valid ? '' : 'Informe um e-mail, CPF ou CNPJ válido.';
      }

      const idWrapper = identifierInput ? identifierInput.closest('.cadastro-field') : null;
      const pwdWrapper = passwordInput ? passwordInput.closest('.cadastro-field') : null;
      setFieldState(idWrapper, identifierError, idValid, idErrorMsg);

      const pwdValid = Boolean(pwd && pwd.trim());
      setFieldState(pwdWrapper, passwordError, pwdValid, pwdValid ? '' : 'Informe sua senha.');

      if (!idValid || !pwdValid) {
        if (!idValid && identifierInput) identifierInput.focus();
        else if (passwordInput) passwordInput.focus();
        return;
      }

      const loginEndpoint = resolveEndpoint('loginEndpoint', '/api/auth/login');
      if (!loginEndpoint) {
        showBannerAlert(
          loginAlert,
          'warning',
          'Acesso aguardando integração com o backend',
          'A interface de acesso está pronta, porém o servidor de autenticação ainda não está conectado neste ambiente estático.',
          false
        );
        return;
      }

      if (loginSubmitBtn) loginSubmitBtn.disabled = true;
      try {
        const cfg = getApiConfig();
        const identifier = rawId.includes('@') ? rawId.toLowerCase() : onlyDigits(rawId);
        const { response, data } = await postJsonWithTimeout(loginEndpoint, { identifier, password: pwd }, cfg.timeoutMs);

        if (response.ok && (!data || data.success !== false)) {
          showBannerAlert(
            loginAlert,
            'success',
            'Autenticação realizada',
            'Acesso confirmado. Redirecionando...',
            false
          );
          if (data && data.redirectUrl) {
            window.location.href = data.redirectUrl;
          }
          return;
        }

        showBannerAlert(
          loginAlert,
          'error',
          'Não foi possível acessar',
          (data && data.message) || 'E-mail/CPF/CNPJ ou senha inválidos.',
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
        if (loginSubmitBtn) loginSubmitBtn.disabled = false;
      }
    });
  }
})(typeof window !== 'undefined' ? window : globalThis);
