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
