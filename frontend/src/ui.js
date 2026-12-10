import { installThemeRuntime } from './theme-runtime.js';
const themeRuntime = installThemeRuntime(globalThis);
export const { normalizeTheme, resolvedTheme, createThemeController, getThemeController } = themeRuntime;

export const NAVIGATION = [
  { id: 'passwords', label: 'Мои пароли', icon: 'home' },
  { id: 'vaults', label: 'Хранилища', icon: 'layers' },
  { id: 'security', label: 'Безопасность', icon: 'shield' },
  { id: 'devices', label: 'Устройства', icon: 'devices' },
  { id: 'settings', label: 'Настройки', icon: 'settings' },
];
export const CATEGORIES = ['Общие', 'Работа', 'Соцсети', 'Игры', 'Финансы'];
export const validView = value => NAVIGATION.some(item => item.id === value) ? value : 'passwords';
export function accountLabel(account) {
  const [title, category] = String(account.title || '').split('|||');
  return { title, category: category || 'Общие' };
}
const COMMON_WEAK_WORDS = new Set([
  'password', 'passwd', 'pass', 'parol', 'пароль',
  'qwerty', 'qwertyuiop', 'asdf', 'asdfgh', 'zxcv', 'zxcvbn',
  'йцукен', 'фывапр', 'ячсмит',
  'admin', 'administrator', 'root', 'login', 'user',
  'welcome', 'letmein', 'iloveyou', 'monkey', 'dragon',
  'football', 'baseball', 'master', 'shadow', 'superman',
  'trustno', 'secret', 'привет', 'любовь', 'солнце',
  'котик', 'тест', 'test', 'sample', 'example',
  'default', 'changeme', 'summer', 'winter', 'spring',
  'autumn', 'january', 'february', 'march', 'april',
  'june', 'july', 'august', 'september', 'october',
  'november', 'december', 'monday', 'friday', 'sunday',
  'company', 'service', 'account', 'google', 'github',
  'yandex', 'mail', 'bank', 'proto', 'passwordsaver',
  'mtusi', 'мтуси',
]);

const COMMON_WEAK_SUBSTRINGS = [
  'password', 'qwerty', 'asdfgh', 'zxcvbn', 'йцукен', 'пароль',
  'letmein', 'welcome', 'iloveyou', 'changeme', 'admin123', '123456',
];

const SEQUENCE_ALPHABETS = [
  'abcdefghijklmnopqrstuvwxyz',
  '0123456789',
  'qwertyuiop',
  'asdfghjkl',
  'zxcvbnm',
  'йцукенгшщзхъ',
  'фывапролджэ',
  'ячсмитьбю',
];

function foldLeetChar(ch) {
  switch (ch) {
    case '0': return 'o';
    case '1':
    case '!': return 'i';
    case '3': return 'e';
    case '4':
    case '@': return 'a';
    case '5':
    case '$': return 's';
    case '7': return 't';
    default: return ch.toLocaleLowerCase();
  }
}

function hasRepeatedRunOrChunk(chars) {
  const n = chars.length;
  let run = 1;
  for (let i = 1; i < n; i++) {
    if (chars[i] === chars[i - 1]) {
      run += 1;
      if (run >= 4) return true;
    } else {
      run = 1;
    }
  }
  for (let period = 1; period <= 4 && period * 2 <= n; period++) {
    let matches = 0;
    for (let i = period; i < n; i++) {
      if (chars[i] === chars[i % period]) matches += 1;
    }
    if ((matches + period) / n >= 0.75) return true;
  }
  return false;
}

function maxSequenceRunLen(lowerChars) {
  const n = lowerChars.length;
  if (n < 4) return 0;
  let best = 0;
  for (const alpha of SEQUENCE_ALPHABETS) {
    const ar = [...alpha];
    const pos = new Map();
    ar.forEach((ch, idx) => pos.set(ch, idx));
    let asc = 1;
    let desc = 1;
    for (let i = 1; i < n; i++) {
      const pPrev = pos.get(lowerChars[i - 1]);
      const pCur = pos.get(lowerChars[i]);
      if (pPrev !== undefined && pCur !== undefined && pCur === pPrev + 1) asc += 1;
      else asc = 1;
      if (pPrev !== undefined && pCur !== undefined && pCur === pPrev - 1) desc += 1;
      else desc = 1;
      if (asc > best) best = asc;
      if (desc > best) best = desc;
    }
  }
  return best;
}

function makeStrengthInfo(score) {
  if (score <= 0) return { score: 0, label: 'Пустой', tone: 'weak', weak: true };
  if (score === 1) return { score: 1, label: 'Слабый', tone: 'weak', weak: true };
  if (score === 2) return { score: 2, label: 'Средний', tone: 'fair', weak: false };
  if (score === 3) return { score: 3, label: 'Хороший', tone: 'good', weak: false };
  return { score: 4, label: 'Надёжный', tone: 'strong', weak: false };
}

export function estimatePasswordStrength(password) {
  const value = String(password || '');
  const chars = [...value];
  const n = chars.length;
  if (n === 0) return makeStrengthInfo(0);
  if (n < 8) return makeStrengthInfo(1);

  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  let hasSymbol = false;
  const unique = new Set();
  const lowerChars = [];
  let foldedAll = '';
  let alphaCore = '';
  let foldedAlphaCore = '';

  for (const ch of chars) {
    unique.add(ch);
    const lc = ch.toLocaleLowerCase();
    lowerChars.push(lc);
    const fc = foldLeetChar(ch);
    foldedAll += fc;

    if (/\p{Ll}/u.test(ch)) {
      hasLower = true;
      alphaCore += lc;
      foldedAlphaCore += lc;
    } else if (/\p{Lu}/u.test(ch)) {
      hasUpper = true;
      alphaCore += lc;
      foldedAlphaCore += lc;
    } else if (/\p{Nd}/u.test(ch)) {
      hasDigit = true;
      if (/\p{L}/u.test(fc)) foldedAlphaCore += fc;
    } else if (/\s/u.test(ch)) {
      // separator
    } else {
      hasSymbol = true;
      if (/\p{L}/u.test(fc)) foldedAlphaCore += fc;
    }
  }

  if (unique.size <= 4) return makeStrengthInfo(1);

  const classes = Number(hasLower) + Number(hasUpper) + Number(hasDigit) + Number(hasSymbol);
  if (COMMON_WEAK_WORDS.has(alphaCore) || COMMON_WEAK_WORDS.has(foldedAlphaCore)) {
    return makeStrengthInfo(1);
  }
  if (!alphaCore && n < 14) return makeStrengthInfo(1);

  const tokens = value.toLocaleLowerCase().split(/[^\p{L}]+/u).filter(t => [...t].length >= 3 && !COMMON_WEAK_WORDS.has(t));
  const distinctWords = new Set(tokens).size;

  const hasRepetition = hasRepeatedRunOrChunk(chars) || (unique.size / n) < 0.45;
  const seqLen = maxSequenceRunLen(lowerChars);

  let score = 1;
  if (distinctWords >= 4 && n >= 20 && !hasRepetition) score = 4;
  else if (distinctWords >= 3 && n >= 18 && classes >= 3 && !hasRepetition) score = 4;
  else if (n >= 16 && classes >= 3) score = 4;
  else if (n >= 14 && classes >= 4 && unique.size >= 10) score = 4;
  else if (n >= 12 && classes >= 3) score = 3;
  else if (n >= 10 && classes >= 3) score = 2;
  else if (n >= 12 && classes >= 2) score = 2;
  else if (n >= 8 && classes >= 2) score = 2;

  if (classes <= 1) {
    if (n < 16) score = Math.min(score, 1);
    else if (n < 24) score = Math.min(score, 2);
    else score = Math.min(score, 3);
  }

  if (hasRepetition) score -= 2;
  if (seqLen >= 4) {
    if (seqLen / n >= 0.5) score = Math.min(score, 1);
    else score -= 1;
  }

  for (const sub of COMMON_WEAK_SUBSTRINGS) {
    if (foldedAll.includes(sub)) {
      if ([...sub].length / n >= 0.45) score -= 2;
      else score -= 1;
      break;
    }
  }

  if (n < 10 && classes < 3) score = Math.min(score, 1);
  return makeStrengthInfo(Math.max(1, Math.min(4, score)));
}

export function isWeak(password) {
  return estimatePasswordStrength(password).weak;
}

export function isOld(updatedAt, now = Date.now()) {
  return Number(updatedAt) > 0 && now / 1000 - Number(updatedAt) > 180 * 24 * 60 * 60;
}
export function safeExternalURL(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return '';
  try {
    const candidate = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) ? trimmed : `https://${trimmed}`;
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
    return parsed.href;
  } catch {
    return '';
  }
}
export function displayDomain(raw) {
  const safe = safeExternalURL(raw);
  if (!safe) return '';
  try {
    return new URL(safe).hostname.replace(/^www\./i, '');
  } catch {
    return '';
  }
}
const AVATAR_TONES = ['blue', 'indigo', 'violet', 'emerald', 'teal', 'amber', 'rose', 'slate'];
function stableHash(text) {
  let hash = 2166136261;
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}
function extractInitials(title, domain) {
  const cleanTitle = String(title || '').trim();
  const words = cleanTitle.split(/[\s._\-/]+/).filter(Boolean);
  if (words.length >= 2) {
    const first = [...words[0]][0] || '';
    const second = [...words[1]][0] || '';
    return (first + second).toLocaleUpperCase();
  }
  if (words.length === 1) {
    const chars = [...words[0]];
    return chars.slice(0, 2).join('').toLocaleUpperCase();
  }
  if (domain) {
    const hostPart = domain.split('.')[0] || domain;
    return [...hostPart].slice(0, 2).join('').toLocaleUpperCase();
  }
  return 'PS';
}
export function serviceAvatar(account) {
  const { title, category } = accountLabel(account || {});
  const domain = displayDomain(account?.url);
  const signature = `${domain} ${title}`.toLocaleLowerCase();
  if (signature.includes('github')) {
    return { kind: 'icon', icon: 'github', text: 'GH', tone: 'slate', domain };
  }
  const text = extractInitials(title, domain);
  let tone = '';
  if (category === 'Финансы' || /(bank|банк|сбер|тиньк|т-банк|альфа|втб|vtb|paypal|stripe)/i.test(signature)) {
    tone = 'emerald';
  } else if (/(proton|mail|почт|gmail|outlook|yandex|яндекс)/i.test(signature)) {
    tone = 'indigo';
  } else if (category === 'Соцсети' || /(telegram|discord|vk\.com|twitter|reddit)/i.test(signature)) {
    tone = 'blue';
  } else if (category === 'Игры' || /(steam|epic|xbox|playstation|battlenet)/i.test(signature)) {
    tone = 'violet';
  } else {
    const seed = domain || title.toLocaleLowerCase() || category;
    tone = AVATAR_TONES[stableHash(seed) % AVATAR_TONES.length];
  }
  return { kind: 'monogram', icon: '', text, tone, domain };
}
function isAccountWeak(account) {
  if (typeof account?.weak === 'boolean') return account.weak;
  if (account?.strength && typeof account.strength.score === 'number') return account.strength.score <= 1;
  return isWeak(account?.password || '');
}

function buildReuseCounts(accounts) {
  const counts = new Map();
  for (const item of accounts) {
    if (typeof item?.password === 'string' && item.password) {
      counts.set(item.password, (counts.get(item.password) || 0) + 1);
    }
  }
  return counts;
}

export function accountHealthFlags(account, allAccounts = [], now = Date.now()) {
  const hasPrecomputedStrength = account?.strength && typeof account.strength.score === 'number' && typeof account.strength.tone === 'string';
  const strength = hasPrecomputedStrength ? account.strength : estimatePasswordStrength(account?.password || '');
  const weak = typeof account?.weak === 'boolean' ? account.weak : strength.score <= 1;

  let reusedCount = 0;
  if (typeof account?.reusedCount === 'number') {
    reusedCount = account.reusedCount;
  } else if (typeof account?.password === 'string' && account.password) {
    const list = Array.isArray(allAccounts) && allAccounts.length ? allAccounts : (account ? [account] : []);
    for (const item of list) {
      if (item?.password === account.password) reusedCount += 1;
    }
  }
  const reused = typeof account?.reused === 'boolean' ? account.reused : reusedCount > 1;
  return {
    strength,
    weak,
    reusedCount,
    reused,
    old: isOld(account?.updatedAt, now),
  };
}
export function vaultHealthScore({ total = 0, weak = 0, reused = 0, old = 0, totpEnabled = false } = {}) {
  if (!total || total <= 0) return null;
  const safeTotal = Math.max(1, total);
  const weakPenalty = Math.round((weak / safeTotal) * 45);
  const reusedPenalty = Math.round((reused / safeTotal) * 30);
  const oldPenalty = Math.round((old / safeTotal) * 15);
  const totpPenalty = totpEnabled ? 0 : 10;
  const score = Math.max(0, Math.min(100, 100 - weakPenalty - reusedPenalty - oldPenalty - totpPenalty));
  const tone = score >= 80 ? 'strong' : score >= 50 ? 'fair' : 'weak';
  const label = score >= 80 ? 'Отличная защита' : score >= 50 ? 'Есть рекомендации' : 'Требует внимания';
  return { score, tone, label };
}
export function formatUpdatedDate(unixSeconds) {
  const ts = Number(unixSeconds);
  if (!Number.isFinite(ts) || ts <= 1) return 'Не указано';
  try {
    return new Date(ts * 1000).toLocaleDateString('ru-RU', { day: '2-digit', month: 'short', year: 'numeric' });
  } catch {
    return 'Не указано';
  }
}
export function auditPasswords(accounts, now = Date.now()) {
  const needsFallbackCounts = accounts.some(a => typeof a?.reused !== 'boolean' && typeof a?.reusedCount !== 'number');
  const counts = needsFallbackCounts ? buildReuseCounts(accounts) : null;
  let weak = 0;
  let reused = 0;
  let old = 0;
  for (const a of accounts) {
    if (isAccountWeak(a)) weak += 1;
    const isReused = typeof a?.reused === 'boolean'
      ? a.reused
      : (typeof a?.reusedCount === 'number' ? a.reusedCount > 1 : (counts?.get(a.password) || 0) > 1);
    if (isReused) reused += 1;
    if (isOld(a.updatedAt, now)) old += 1;
  }
  return { weak, reused, old };
}
export function filterAccounts(accounts, query, category, risk = 'all') {
  const needsFallbackCounts = risk === 'reused' && accounts.some(a => typeof a?.reused !== 'boolean' && typeof a?.reusedCount !== 'number');
  const counts = needsFallbackCounts ? buildReuseCounts(accounts) : null;
  const needle = String(query || '').toLocaleLowerCase();
  const filtered = accounts.filter(a => {
    const label = accountLabel(a);
    const haystack = [label.title, a.login, a.url || '', a.notes || ''].some(field => String(field).toLocaleLowerCase().includes(needle));
    const categoryMatch = category === 'Все' || (category === 'Избранное' ? Boolean(a.favorite) : label.category === category);
    const isReused = typeof a?.reused === 'boolean'
      ? a.reused
      : (typeof a?.reusedCount === 'number' ? a.reusedCount > 1 : (counts?.get(a.password) || 0) > 1);
    return haystack && categoryMatch &&
      (risk === 'all' || risk === 'weak' && isAccountWeak(a) || risk === 'reused' && isReused ||
       risk === 'old' && isOld(a.updatedAt) || risk === 'breached' && a.isBreached === true);
  });
  return filtered.sort((a, b) => Number(Boolean(b.favorite)) - Number(Boolean(a.favorite)));
}
