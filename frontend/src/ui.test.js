import { installThemeRuntime } from './theme-runtime.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { createThemeController, normalizeTheme, resolvedTheme, validView, accountLabel, filterAccounts, auditPasswords, estimatePasswordStrength, safeExternalURL, displayDomain, serviceAvatar, accountHealthFlags, vaultHealthScore, formatUpdatedDate } from './ui.js';

test('new installations use light while existing theme values remain compatible', () => {
  assert.equal(normalizeTheme(null), 'light');
  assert.equal(normalizeTheme('light'), 'light');
  assert.equal(normalizeTheme('dark'), 'dark');
  assert.equal(normalizeTheme('winter'), 'winter');
  assert.equal(normalizeTheme('unexpected'), 'light');
  assert.equal(resolvedTheme('winter', false), 'winter');
  assert.equal(resolvedTheme('system', true), 'dark');
  assert.equal(resolvedTheme('system', false), 'light');
});
test('theme persists only its preference and follows live system changes with cleanup', () => {
  const saved = new Map([['theme','dark']]);
  const root = { dataset:{} };
  let listener;
  const media = { matches:false, addEventListener:(_, fn) => listener=fn, removeEventListener:(_, fn) => { assert.equal(fn, listener); listener=null; } };
  const controller = createThemeController({ storage:{ getItem:k=>saved.get(k), setItem:(k,v)=>saved.set(k,v) }, root, media });
  assert.equal(root.dataset.theme, 'dark');
  controller.set('system');
  assert.equal(saved.get('theme'), 'system');
  assert.equal(root.dataset.theme, 'light');
  media.matches=true; listener();
  assert.equal(root.dataset.theme, 'dark');
  controller.set('light'); listener();
  assert.equal(root.dataset.theme, 'light');
  assert.deepEqual([...saved.keys()], ['theme']);
  controller.destroy(); assert.equal(listener, null);
});
test('unavailable preference storage does not break the UI', () => {
  const root = { dataset:{} };
  const controller = createThemeController({ storage:{ getItem(){throw Error();}, setItem(){throw Error();} }, root, media:{ matches:true, addEventListener(){}, removeEventListener(){} } });
  assert.equal(root.dataset.theme, 'light');
  controller.set('dark'); assert.equal(root.dataset.theme, 'dark');
  controller.destroy();
});
test('navigation accepts implemented screens and refuses unknown routes', () => {
  for (const view of ['passwords','vaults','security','devices','settings']) assert.equal(validView(view), view);
  assert.equal(validView('remote-sync'), 'passwords');
});
test('category display preserves legacy and unknown category values without changing records', () => {
  const account = { id:'1', title:'Example|||Особая', login:'synthetic', password:'Synthetic!123' };
  assert.deepEqual(accountLabel(account), { title:'Example', category:'Особая' });
  assert.equal(accountLabel({ title:'Legacy' }).category, 'Общие');
  assert.deepEqual(filterAccounts([account], 'example', 'Особая'), [account]);
  assert.equal(account.title, 'Example|||Особая');
});
test('security counts include weak, reused and old passwords including special object keys', () => {
  const accounts = [{ title:'a', login:'x', password:'__proto__', updatedAt:1 }, { title:'b', login:'y', password:'__proto__', updatedAt:0 }, { title:'c', login:'z', password:'Synthetic-Strong!123', updatedAt:Date.now()/1000 }];
  assert.deepEqual(auditPasswords(accounts), { weak:2, reused:2, old:1 });
  assert.equal(filterAccounts(accounts, '', 'Все', 'weak').length, 2);
  assert.equal(filterAccounts(accounts, '', 'Все', 'reused').length, 2);
  assert.equal(filterAccounts(accounts, '', 'Все', 'breached').length, 0);
});


test('head bootstrap and App share one controller with idempotent cleanup', () => {
  let listeners=0;
  const root={dataset:{}};
  const env={document:{documentElement:root},localStorage:{getItem:()=> 'system'},
    matchMedia:()=>({matches:true,addEventListener(){listeners++;},removeEventListener(){listeners--;}})};
  const runtime=installThemeRuntime(env);
  assert.equal(root.dataset.theme,'dark');
  assert.equal(listeners,1);
  const controller=runtime.getThemeController();
  assert.equal(installThemeRuntime(env),runtime);
  assert.equal(runtime.getThemeController(),controller);
  assert.equal(listeners,1);
  controller.destroy();controller.destroy();
  assert.equal(listeners,0);
  runtime.getThemeController().destroy();
  assert.equal(listeners,0);
});

test('bootstrap handles a throwing storage getter before first render', () => {
  const root={dataset:{}};
  const env={document:{documentElement:root},get localStorage(){throw Error('denied');},
    matchMedia:()=>({matches:true,addEventListener(){},removeEventListener(){}})};
  const runtime=installThemeRuntime(env);
  assert.equal(root.dataset.theme,'light');
  runtime.getThemeController().set('dark');
  assert.equal(root.dataset.theme,'dark');
  runtime.getThemeController().destroy();
});

test('rich search covers URL/notes, favorites sort first, and safeExternalURL blocks unsafe schemes', () => {
  const fav = { id: '2', title: 'Bank|||Финансы', login: 'u2', password: 'Strong!Password99', url: 'https://bank.example.test/login', notes: 'резервный пин', favorite: true };
  const regular = { id: '1', title: 'Forum|||Общие', login: 'u1', password: 'Strong!Password88', url: 'forum.example.test' };
  const ordered = filterAccounts([regular, fav], '', 'Все');
  assert.deepEqual(ordered.map(a => a.id), ['2', '1']);
  assert.deepEqual(filterAccounts([regular, fav], '', 'Избранное').map(a => a.id), ['2']);
  assert.deepEqual(filterAccounts([regular, fav], 'резервный', 'Все').map(a => a.id), ['2']);
  assert.deepEqual(filterAccounts([regular, fav], 'forum.example', 'Все').map(a => a.id), ['1']);
  assert.equal(safeExternalURL('javascript:alert(1)'), '');
  assert.equal(safeExternalURL('data:text/html,x'), '');
  assert.equal(safeExternalURL('github.com'), 'https://github.com/');
  assert.equal(displayDomain('https://www.github.com/org'), 'github.com');
  assert.equal(estimatePasswordStrength('1234').tone, 'weak');
  assert.equal(estimatePasswordStrength('Amber-Falcon-Bridge-River-42').tone, 'strong');
});

test('serviceAvatar generates deterministic offline icons/monograms and vaultHealthScore evaluates hygiene', () => {
  const gh = serviceAvatar({ title: 'GitHub|||Работа', url: 'https://github.com/org' });
  assert.equal(gh.kind, 'icon');
  assert.equal(gh.icon, 'github');
  assert.equal(gh.tone, 'slate');

  const bank = serviceAvatar({ title: 'Банк Пример|||Финансы' });
  assert.equal(bank.kind, 'monogram');
  assert.equal(bank.text, 'БП');
  assert.equal(bank.tone, 'emerald');

  const proton = serviceAvatar({ title: 'Proton Mail|||Работа', url: 'https://mail.proton.me' });
  assert.equal(proton.kind, 'monogram');
  assert.equal(proton.text, 'PM');
  assert.equal(proton.tone, 'indigo');

  const custom1 = serviceAvatar({ title: 'Acme Portal|||Общие', url: 'https://acme.example.test' });
  const custom2 = serviceAvatar({ title: 'Acme Portal|||Общие', url: 'https://acme.example.test' });
  assert.deepEqual(custom1, custom2);
  assert.equal(custom1.text, 'AP');

  const list = [
    { id: '1', password: 'weak', updatedAt: 1 },
    { id: '2', password: 'weak', updatedAt: Math.floor(Date.now() / 1000) },
    { id: '3', password: 'Amber-Falcon-Bridge-River-42', updatedAt: Math.floor(Date.now() / 1000) },
  ];
  const flags1 = accountHealthFlags(list[0], list);
  assert.equal(flags1.weak, true);
  assert.equal(flags1.reused, true);
  assert.equal(flags1.reusedCount, 2);
  assert.equal(flags1.old, true);

  const flags3 = accountHealthFlags(list[2], list);
  assert.equal(flags3.weak, false);
  assert.equal(flags3.reused, false);
  assert.equal(flags3.old, false);
  assert.equal(flags3.strength.tone, 'strong');

  assert.equal(vaultHealthScore({ total: 0 }), null);
  const strongHealth = vaultHealthScore({ total: 4, weak: 0, reused: 0, old: 0, totpEnabled: true });
  assert.equal(strongHealth.score, 100);
  assert.equal(strongHealth.tone, 'strong');
  const weakHealth = vaultHealthScore({ total: 4, weak: 4, reused: 4, old: 4, totpEnabled: false });
  assert.equal(weakHealth.score, 0);
  assert.equal(weakHealth.tone, 'weak');

  assert.equal(formatUpdatedDate(0), 'Не указано');
  assert.notEqual(formatUpdatedDate(1794600000), 'Не указано');
});

test('unified strength meter penalizes templates/repeats without fake bit counts and stays consistent with isWeak', () => {
  for (const pw of ['Password2026!', 'P@ssw0rd!2026', 'Qwerty123!', 'Admin2025!', 'aaaaAAAA1111!!!!', 'abcabcabcabc', '1234567890123456']) {
    const res = estimatePasswordStrength(pw);
    assert.equal(res.tone, 'weak', `expected ${pw} to be weak`);
    assert.equal(res.weak, true);
    assert.equal('bits' in res, false, 'must not expose misleading bit precision');
  }
  const strong = estimatePasswordStrength('Amber-Falcon-Bridge-River-42');
  assert.equal(strong.tone, 'strong');
  assert.equal(strong.weak, false);
  // Precomputed backend summaries work in O(1) without plaintext password fields.
  const precomputed = [
    { id: 'a', title: 'A|||Общие', login: 'u1', updatedAt: 1, strength: { score: 1, label: 'Слабый', tone: 'weak', weak: true }, weak: true, reusedCount: 2, reused: true },
    { id: 'b', title: 'B|||Общие', login: 'u2', updatedAt: Math.floor(Date.now() / 1000), strength: { score: 4, label: 'Надёжный', tone: 'strong', weak: false }, weak: false, reusedCount: 2, reused: true },
  ];
  assert.deepEqual(auditPasswords(precomputed), { weak: 1, reused: 2, old: 1 });
  assert.equal(accountHealthFlags(precomputed[0]).reusedCount, 2);
  assert.equal(filterAccounts(precomputed, '', 'Все', 'reused').length, 2);
  assert.equal(filterAccounts(precomputed, '', 'Все', 'weak').length, 1);
});
