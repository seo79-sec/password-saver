import test from 'node:test';
import assert from 'node:assert/strict';
import { clearClipboardIfUnchanged, createClipboardController, validChoice, isSecretVisible, toggleSecretVisibility, createGenerationGuard, resolveForGeneration, resolveCapabilityForGeneration, checkHIBPPasswords, loginModeForVaultStatus, canOfferV2BackupRecovery, storageLocationMode, storageDiagnosticNotice, hasStorageBackup, friendlyBackendError } from './security.js';

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

test('late native directory and migration tokens are cancelled after logout or modal close', async () => {
  for (const result of [{ token: 'native-selection', path: 'synthetic-path' }, 'copy-token']) {
    const guard = createGenerationGuard();
    const response = deferred();
    const cancelled = [];
    let opened = false;
    const pending = resolveCapabilityForGeneration(response.promise, guard, guard.capture(),
      async value => cancelled.push(value), () => { opened = true; });
    guard.invalidate(); // same invalidation used on logout, close and destroy
    response.resolve(result);
    assert.equal(await pending, false);
    assert.equal(opened, false);
    assert.deepEqual(cancelled, [result]);
  }
});

test('current native selection opens verification; stale selection cannot replace a newer choice', async () => {
  const guard = createGenerationGuard();
  const oldResult = deferred();
  const applied = [];
  const cancelled = [];
  const oldRequest = resolveCapabilityForGeneration(oldResult.promise, guard, guard.capture(),
    async result => cancelled.push(result), result => applied.push(result));
  guard.advance();
  const current = { token: 'current-selection', path: 'synthetic-folder' };
  assert.equal(await resolveCapabilityForGeneration(Promise.resolve(current), guard, guard.capture(),
    async result => cancelled.push(result), result => applied.push(result)), true);
  oldResult.resolve({ token: 'expired-selection' });
  assert.equal(await oldRequest, false);
  assert.deepEqual(applied, [current]);
  assert.deepEqual(cancelled, [{ token: 'expired-selection' }]);
});

test('expired backend capability cancellation cannot revive a closed migration', async () => {
  const guard = createGenerationGuard();
  const generation = guard.capture();
  guard.invalidate();
  assert.equal(await resolveCapabilityForGeneration(Promise.resolve('expired'), guard, generation,
    async () => { throw new Error('already expired'); }, () => assert.fail('stale result applied')), false);
});

test('clipboard cleanup only clears the password it originally copied', async () => {
  const writes = [];
  const clipboard = { readText: async () => 'user copied something else', writeText: async value => writes.push(value) };
  assert.equal(await clearClipboardIfUnchanged(clipboard, 'secret'), false);
  assert.deepEqual(writes, []);
});

test('clipboard cleanup clears unchanged password', async () => {
  const writes = [];
  const clipboard = { readText: async () => 'secret', writeText: async value => writes.push(value) };
  assert.equal(await clearClipboardIfUnchanged(clipboard, 'secret'), true);
  assert.deepEqual(writes, ['']);
});

test('denied clipboard read rejects without writing', async () => {
  let wrote = false;
  const clipboard = { readText: async () => { throw new Error('denied'); }, writeText: async () => { wrote = true; } };
  await assert.rejects(clearClipboardIfUnchanged(clipboard, 'secret'));
  assert.equal(wrote, false);
});

test('preferences accept supported choices and fall back safely', () => {
  assert.equal(validChoice('10', [1, 5, 10, 15], 1), 10);
  assert.equal(validChoice('999', [1, 5, 10, 15], 1), 1);
});

test('vault status chooses only the selected login path and blocks ambiguous state', () => {
  assert.equal(loginModeForVaultStatus({ state: 'v1-active' }), 'v1');
  assert.equal(loginModeForVaultStatus({ state: 'v1-prepared', v2ContainerPresent: true }), 'v1');
  assert.equal(loginModeForVaultStatus({ state: 'v1-prepared', v2ContainerPresent: false }), 'blocked');
  assert.equal(loginModeForVaultStatus({ state: 'v2-active' }), 'v2');
  assert.equal(loginModeForVaultStatus({ state: 'uninitialized' }), 'setup');
  assert.equal(loginModeForVaultStatus({ state: 'ambiguous' }), 'blocked');
  assert.equal(loginModeForVaultStatus(null), 'blocked');
});

test('v2 backup recovery is offered only when v2 is active and backup exists', () => {
  assert.equal(canOfferV2BackupRecovery({ state: 'v2-active', v2BackupPresent: true }), true);
  assert.equal(canOfferV2BackupRecovery({ state: 'v2-active', v2BackupPresent: false }), false);
  assert.equal(canOfferV2BackupRecovery({ state: 'v1-active', v2BackupPresent: true }), false);
  assert.equal(canOfferV2BackupRecovery({ state: 'ambiguous', v2BackupPresent: true }), false);
});

test('storage location states distinguish migration, conflict, ready and blocked', () => {
  assert.equal(storageLocationMode({ state: 'ready' }), 'ready');
  assert.equal(storageLocationMode({ state: 'migration-required' }), 'migration');
  assert.equal(storageLocationMode({ state: 'conflict' }), 'conflict');
  assert.equal(storageLocationMode({ state: 'error' }), 'blocked');
  assert.equal(hasStorageBackup({ backupPresent: true }), true);
  assert.equal(hasStorageBackup({ backupPresent: false }), false);
});

test('backend errors are rendered as safe actionable messages', () => {
  assert.match(friendlyBackendError(new Error('v2 vault authentication failed')), /Мастер-пароль/);
  assert.match(friendlyBackendError('v2 activation challenge expired'), /истёк/);
  assert.match(friendlyBackendError('active v2 vault is missing'), /автоматически не открываются/);
  assert.match(friendlyBackendError('master password must be at least 12 characters'), /12 символов/);
  assert.match(friendlyBackendError('different vault files exist in both locations'), /ничего не перезаписало/);
  assert.doesNotMatch(friendlyBackendError('unexpected secret-bearing error'), /unexpected secret-bearing error/);
  assert.match(friendlyBackendError('checkpoint differs from the verified relay prefix; complete normal exchange before exporting'), /Сначала завершите штатный обмен/);
  assert.match(friendlyBackendError('Снимок содержит правки сверх проверенного курсора. Сначала завершите штатный обмен и повторите экспорт'), /Сначала завершите штатный обмен/);
  assert.match(friendlyBackendError('invalid reconnect checkpoint: invalid reconnect checkpoint signature'), /не прошла проверку подписи/);
  assert.match(friendlyBackendError('lan invitation expired'), /5 минут/);
  assert.match(friendlyBackendError('owner confirmation required'), /код сверки/);
  assert.match(friendlyBackendError('unauthorized lan request'), /Отклонено основным ПК/);
  assert.match(friendlyBackendError('Введите текст подсказки или выберите предложенную фразу'), /Предложить фразу/);
  assert.match(friendlyBackendError('Подсказка к мастер-паролю не должна превышать 160 символов'), /160 символов/);
  assert.match(friendlyBackendError('Подсказка для экрана входа не должна содержать слова, начало, окончание, последовательности цифр или фрагменты мастер-пароля'), /нейтральный образ/);
});

test('password visibility is hidden initially and toggles per record', () => {
  const initial = new Set();
  assert.equal(isSecretVisible(initial, 'a'), false);
  const shown = toggleSecretVisibility(initial, 'a');
  assert.equal(isSecretVisible(shown, 'a'), true);
  assert.equal(isSecretVisible(shown, 'b'), false);
  assert.equal(isSecretVisible(toggleSecretVisibility(shown, 'a'), 'a'), false);
});

test('late account response is ignored after session invalidation', async () => {
  const guard = createGenerationGuard();
  const token = guard.capture();
  const response = deferred();
  const visibleAccounts = [];
  const loading = resolveForGeneration(response.promise, guard, token, value => visibleAccounts.push(...value));

  guard.invalidate(); // lock/logout happened while GetAccounts was pending
  response.resolve([{ id: 'secret-account', password: 'must-not-return' }]);
  assert.equal(await loading, false);
  assert.deepEqual(visibleAccounts, []);
});

test('late HIBP response after abort is rejected and cannot commit UI state', async () => {
  const controller = new AbortController();
  const generation = createGenerationGuard();
  const token = generation.capture();
  const response = deferred();
  let fetchSignal;
  const account = { id: 'a', password: 'sample' };
  const pending = checkHIBPPasswords([account], {
    signal: controller.signal,
    digest: async () => new Uint8Array(20).fill(1).buffer,
    fetchImpl: (_url, options) => { fetchSignal = options.signal; return response.promise; },
  });

  await new Promise(resolve => setImmediate(resolve));
  assert.equal(fetchSignal, controller.signal);
  controller.abort();
  generation.invalidate(); // lock/logout also makes any result stale
  response.resolve({ ok: true, text: async () => 'ignored' }); // fake fetch settles despite abort
  await assert.rejects(pending, { name: 'AbortError' });

  let applied = false;
  assert.equal(await resolveForGeneration(Promise.resolve([{ id: 'a', breached: true }]), generation, token, () => { applied = true; }), false);
  assert.equal(applied, false);
});


test('admissible write residue warns without blocking v1 or v2 login and backup recovery', () => {
  const notice = storageDiagnosticNotice({ state: 'ready', temporaryFiles: 2, diagnostic: 'write-residue' });
  assert.equal(notice.kind, 'warning');
  assert.equal(notice.canOpenFolder, true);
  assert.doesNotMatch(notice.message, /Основное хранилище не изменено/);
  assert.match(notice.message, /не подтверждает целостность/);
  assert.match(notice.message, /Автоматическая очистка не выполняется/);
  assert.equal(storageLocationMode({ state: 'ready' }), 'ready');
  assert.equal(loginModeForVaultStatus({ state: 'v2-active' }), 'v2');
  assert.equal(loginModeForVaultStatus({ state: 'v1-active' }), 'v1');
  assert.equal(canOfferV2BackupRecovery({ state: 'v2-active', v2BackupPresent: true }), true);
});

test('residue without a container is diagnostic and never enables setup', () => {
  const status = { state: 'incomplete-write', temporaryFiles: 1, diagnostic: 'incomplete-write' };
  const notice = storageDiagnosticNotice(status);
  assert.equal(storageLocationMode(status), 'blocked');
  assert.equal(notice.kind, 'blocked');
  assert.match(notice.message, /Создание нового хранилища заблокировано/);
  assert.equal(notice.canOpenFolder, true);
  assert.match(friendlyBackendError('unfinished vault write requires manual inspection before initialization'), /незавершённая запись/i);
});

test('unsafe filesystem objects fail closed without exposing paths or offering removal', () => {
  const status = { state: 'error', diagnostic: 'unsafe-entry', path: 'private-path', contents: 'must-not-appear' };
  const notice = storageDiagnosticNotice(status);
  assert.equal(storageLocationMode(status), 'blocked');
  assert.equal(notice.kind, 'blocked');
  assert.equal(notice.canOpenFolder, true);
  assert.doesNotMatch(JSON.stringify(notice), /private-path|must-not-appear|Удалить/);
  assert.equal(storageDiagnosticNotice({ state: 'ready', temporaryFiles: 0 }), null);
  assert.equal(storageDiagnosticNotice(null), null);
});

test('friendlyBackendError maps v3 workspace, pause, unauthorized relay and 2FA setup errors', () => {
  assert.match(friendlyBackendError('Сначала отключите обмен и экспортируйте рабочую копию v3; изменение...'), /активной рабочей копии v3/i);
  assert.match(friendlyBackendError('exchange session is paused'), /приостановлен/i);
  assert.match(friendlyBackendError('relay unauthorized: HTTP 401'), /Доступ к реле отклонён.*Исправить доступ.*Сверить с HTTPS-реле/i);
  assert.match(friendlyBackendError('x509: certificate signed by unknown authority'), /TLS-сертификат.*Исправить доступ.*Сверить с HTTPS-реле/i);
  assert.match(friendlyBackendError('unexpected EOF'), /Соединение с HTTPS-реле прервано.*повторите текущий шаг/i);
  assert.match(friendlyBackendError('replica generation changed'), /Поколение реплики.*Сверить с HTTPS-реле/i);
  assert.match(friendlyBackendError('двухфакторная аутентификация уже включена'), /уже включена/i);
  assert.match(friendlyBackendError('сессия настройки 2FA не найдена или истекла'), /истекла/i);
  assert.match(friendlyBackendError('pairing code not found'), /Код подключения не найден/i);
  assert.match(friendlyBackendError('pairing code expired'), /Срок действия приглашения истёк/i);
  assert.match(friendlyBackendError('pairing code already used'), /уже использовано/i);
  assert.match(friendlyBackendError('pairing not approved yet'), /ещё не подтвердил/i);
  assert.match(friendlyBackendError('space belongs to another owner'), /другим владельцем/i);
  assert.match(friendlyBackendError('relay URL must be an HTTPS origin'), /Неверный адрес реле/i);
  assert.match(friendlyBackendError('В выбранной папке не найдены файлы частного реле (relay.sqlite или tls.crt)'), /не найдены файлы частного реле/i);
  assert.match(friendlyBackendError('подтверждение аутентификатора отменено пользователем'), /отменено/i);
  assert.match(friendlyBackendError('выбранный аутентификатор не поддерживает WebAuthn PRF'), /не поддерживает WebAuthn PRF/i);
  assert.match(friendlyBackendError('совместимый аутентификатор не найден или не подключён'), /не найден или не подключён/i);
  assert.match(friendlyBackendError('учётная запись аутентификатора не найдена или отозвана на устройстве'), /отозван/i);
  assert.match(friendlyBackendError('восстановление с WebAuthn PRF недоступно на этой системе'), /недоступно на этой системе/i);
  assert.match(friendlyBackendError('восстановление с аутентификатором не настроено для этого хранилища'), /не настроено/i);
  assert.match(friendlyBackendError('не удалось подтвердить зарегистрированный аутентификатор и контейнер'), /Не удалось подтвердить/i);
  assert.match(friendlyBackendError('двухфакторная аутентификация не включена'), /не включена/i);
  assert.match(friendlyBackendError('подтверждение сброса 2FA истекло'), /сброса 2FA истёк/i);
  assert.match(friendlyBackendError('подтверждение восстановления рабочей копии v3 истекло'), /рабочей копии v3 истёк/i);
  assert.match(friendlyBackendError('завершите или отмените активную операцию обмена устройств'), /активный обмен устройств/i);
  assert.match(friendlyBackendError('CSV-файл превышает допустимый размер (4 МБ)'), /слишком большой/i);
  assert.match(friendlyBackendError('в CSV-файле не найдена колонка с паролем'), /колонка с паролем/i);
  assert.match(friendlyBackendError('предпросмотр CSV-импорта истёк'), /истёк/i);
  assert.match(friendlyBackendError('Добавление подсказки в мастере восстановления запрещено'), /после входа|во время восстановления/i);
});

test('HIBP check groups unique SHA-1 prefixes, sends Add-Padding header, and ignores zero-count padded lines', async () => {
  const calls = [];
  const hashMap = new Map([
    ['dup-pass', new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee])],
    ['safe-padded', new Uint8Array([0x11, 0x22, 0x33, 0x44, 0x55, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])],
  ]);
  const res = await checkHIBPPasswords(
    [{ id: '1', password: 'dup-pass' }, { id: '2', password: 'dup-pass' }, { id: '3', password: 'safe-padded' }],
    {
      digest: async bytes => hashMap.get(new TextDecoder().decode(bytes)).buffer,
      fetchImpl: async (url, opts) => {
        calls.push({ url, headers: opts?.headers });
        if (url.endsWith('/AABBC')) {
          return { ok: true, text: async () => 'CDDEE11223344556677889900AABBCCDDEE:7\r\n00000000000000000000000000000000000:0\r\n' };
        }
        return { ok: true, text: async () => '34455AABBCCDDEEFF001122334455667788:0\r\n' };
      },
    }
  );
  assert.equal(res.failed, false);
  assert.equal(calls.length, 2, 'duplicate prefix must only trigger one HTTP request');
  assert.equal(calls[0].headers['Add-Padding'], 'true');
  assert.equal(calls[1].headers['Add-Padding'], 'true');
  const byID = new Map(res.results.map(r => [r.id, r.breached]));
  assert.equal(byID.get('1'), true);
  assert.equal(byID.get('2'), true);
  assert.equal(byID.get('3'), false, 'zero-count padded HIBP entry must not be flagged as breached');
});

test('clipboard controller cancels in-flight write on lock without erasing newer user text', async () => {
  // Case 1: cancelled while writeText is pending and clipboard still holds the old value -> cleared.
  let currentText = '';
  const pending1 = deferred();
  const clip1 = {
    readText: async () => currentText,
    writeText: async value => {
      if (value) { await pending1.promise; currentText = value; }
      else { currentText = ''; }
    },
  };
  const ctrl1 = createClipboardController(clip1, 30);
  const copy1 = ctrl1.copy('stale-value');
  ctrl1.cancel();
  pending1.resolve();
  assert.equal(await copy1, false);
  assert.equal(currentText, '');

  // Case 2: cancelled while writeText is pending, then user copied something newer -> newer value preserved.
  currentText = '';
  const pending2 = deferred();
  const clip2 = {
    readText: async () => currentText,
    writeText: async value => {
      if (value === 'stale-value') {
        await pending2.promise;
        currentText = 'newer-user-clipboard';
      } else {
        currentText = value;
      }
    },
  };
  const ctrl2 = createClipboardController(clip2, 30);
  const copy2 = ctrl2.copy('stale-value');
  ctrl2.cancel();
  pending2.resolve();
  assert.equal(await copy2, false);
  assert.equal(currentText, 'newer-user-clipboard');
});
