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
export function isWeak(password) {
  return password.length < 8 || !/[0-9]/.test(password) || !/[^a-zA-Z0-9]/.test(password);
}
export function isOld(updatedAt, now = Date.now()) {
  return Number(updatedAt) > 0 && now / 1000 - Number(updatedAt) > 180 * 24 * 60 * 60;
}
export function estimatePasswordStrength(password) {
  const value = String(password || '');
  if (!value) return { score: 0, bits: 0, label: 'Пустой', tone: 'weak' };
  let pool = 0;
  if (/[a-z]/.test(value)) pool += 26;
  if (/[A-Z]/.test(value)) pool += 26;
  if (/[0-9]/.test(value)) pool += 10;
  if (/[^a-zA-Z0-9\s]/.test(value)) pool += 32;
  if (/\s/.test(value)) pool += 1;
  if (/[а-яёА-ЯЁ]/.test(value)) pool += 33;
  const bits = Math.round(value.length * Math.log2(Math.max(pool, 2)));
  if (value.length < 8 || bits < 36) return { score: 1, bits, label: 'Слабый', tone: 'weak' };
  if (bits < 55) return { score: 2, bits, label: 'Средний', tone: 'fair' };
  if (bits < 75) return { score: 3, bits, label: 'Хороший', tone: 'good' };
  return { score: 4, bits, label: 'Надёжный', tone: 'strong' };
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
export function accountHealthFlags(account, allAccounts = [], now = Date.now()) {
  const password = String(account?.password || '');
  const list = Array.isArray(allAccounts) && allAccounts.length ? allAccounts : (account ? [account] : []);
  let reusedCount = 0;
  if (password) {
    for (const item of list) {
      if (item?.password === password) reusedCount += 1;
    }
  }
  return {
    strength: estimatePasswordStrength(password),
    weak: isWeak(password),
    reusedCount,
    reused: reusedCount > 1,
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
  const counts = new Map();
  for (const account of accounts) counts.set(account.password, (counts.get(account.password) || 0) + 1);
  return {
    weak: accounts.filter(a => isWeak(a.password)).length,
    reused: accounts.filter(a => counts.get(a.password) > 1).length,
    old: accounts.filter(a => isOld(a.updatedAt, now)).length,
  };
}
export function filterAccounts(accounts, query, category, risk = 'all') {
  const counts = new Map();
  if (risk === 'reused') for (const a of accounts) counts.set(a.password, (counts.get(a.password) || 0) + 1);
  const needle = String(query || '').toLocaleLowerCase();
  const filtered = accounts.filter(a => {
    const label = accountLabel(a);
    const haystack = [label.title, a.login, a.url || '', a.notes || ''].some(field => String(field).toLocaleLowerCase().includes(needle));
    const categoryMatch = category === 'Все' || (category === 'Избранное' ? Boolean(a.favorite) : label.category === category);
    return haystack && categoryMatch &&
      (risk === 'all' || risk === 'weak' && isWeak(a.password) || risk === 'reused' && counts.get(a.password) > 1 ||
       risk === 'old' && isOld(a.updatedAt) || risk === 'breached' && a.isBreached === true);
  });
  return filtered.sort((a, b) => Number(Boolean(b.favorite)) - Number(Boolean(a.favorite)));
}
