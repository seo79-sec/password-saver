export const IDLE_MINUTES = [1, 5, 10, 15];
export const CLIPBOARD_SECONDS = [15, 30, 60];

export function createGenerationGuard() {
  let generation = 0;
  return {
    capture: () => generation,
    advance: () => ++generation,
    invalidate: () => ++generation,
    isCurrent: token => token === generation,
  };
}

export async function resolveForGeneration(promise, guard, token, apply) {
  const value = await promise;
  if (!guard.isCurrent(token)) return false;
  apply(value);
  return true;
}

function throwIfAborted(signal) {
  if (signal?.aborted) {
    const error = new Error('The operation was aborted');
    error.name = 'AbortError';
    throw error;
  }
}

export async function checkHIBPPasswords(accounts, { signal, fetchImpl, digest }) {
  const results = [];
  let failed = false;
  const byPrefix = new Map();

  for (const account of accounts) {
    throwIfAborted(signal);
    if (!account?.password) continue;
    try {
      const bytes = new TextEncoder().encode(account.password);
      const hash = new Uint8Array(await digest(bytes));
      throwIfAborted(signal);
      const hashHex = Array.from(hash, byte => byte.toString(16).padStart(2, '0')).join('').toUpperCase();
      const prefix = hashHex.slice(0, 5);
      const suffix = hashHex.slice(5);
      if (!byPrefix.has(prefix)) byPrefix.set(prefix, []);
      byPrefix.get(prefix).push({ id: account.id, suffix });
    } catch (error) {
      if (signal?.aborted) throwIfAborted(signal);
      if (error?.name === 'AbortError') throw error;
      failed = true;
    }
  }

  for (const [prefix, entries] of byPrefix.entries()) {
    throwIfAborted(signal);
    try {
      const response = await fetchImpl(`https://api.pwnedpasswords.com/range/${prefix}`, {
        signal,
        headers: { 'Add-Padding': 'true' },
      });
      throwIfAborted(signal);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const text = await response.text();
      throwIfAborted(signal);
      const breachedSuffixes = new Set();
      for (const rawLine of text.split('\n')) {
        const line = rawLine.trim();
        if (!line) continue;
        const [entrySuffix, countStr] = line.split(':');
        if (!entrySuffix) continue;
        // Ignore HIBP padded dummy entries with count 0.
        if (countStr !== undefined && Number(countStr.trim()) <= 0) continue;
        breachedSuffixes.add(entrySuffix.trim().toUpperCase());
      }
      for (const entry of entries) {
        results.push({ id: entry.id, breached: breachedSuffixes.has(entry.suffix) });
      }
    } catch (error) {
      if (signal?.aborted) throwIfAborted(signal);
      if (error?.name === 'AbortError') throw error;
      failed = true;
    }
  }
  return { results, failed };
}

export function validChoice(value, choices, fallback) {
  const parsed = Number(value);
  return choices.includes(parsed) ? parsed : fallback;
}

export function isSecretVisible(visibleIDs, id) { return visibleIDs.has(id); }

export function toggleSecretVisibility(visibleIDs, id) {
  const next = new Set(visibleIDs);
  if (next.has(id)) next.delete(id); else next.add(id);
  return next;
}

export function loginModeForVaultStatus(status) {
  if (status?.state === 'v2-active') return 'v2';
  if (status?.state === 'uninitialized') return 'setup';
  if (status?.state === 'v1-active') return 'v1';
  if (status?.state === 'v1-prepared' && status.v2ContainerPresent) return 'v1';
  return 'blocked';
}

export function canOfferV2BackupRecovery(status) {
  return status?.state === 'v2-active' && status?.v2BackupPresent === true;
}

export function storageLocationMode(status) {
  if (status?.state === 'ready') return 'ready';
  if (status?.state === 'migration-required') return 'migration';
  if (status?.state === 'conflict') return 'conflict';
  return 'blocked';
}

// Diagnostics describe filesystem metadata only. They never infer that an
// active container or backup has authenticated successfully.
export function storageDiagnosticNotice(status) {
  if (status?.state === 'incomplete-write') {
    return { kind: 'blocked', message: 'Обнаружены незавершённые служебные файлы без основного хранилища или резервной копии. Создание нового хранилища заблокировано. Сохраните копию папки для анализа; не переименовывайте служебный файл в основной контейнер.', canOpenFolder: true };
  }
  if (status?.diagnostic === 'unsafe-entry') {
    return { kind: 'blocked', message: 'В папке хранилища обнаружен небезопасный или неизвестный объект. Вход и запись остановлены. Сохраните копию папки и проверьте её вручную, не переходя по подозрительным ссылкам.', canOpenFolder: true };
  }
  if (status?.temporaryFiles > 0 && status?.diagnostic === 'write-residue') {
    return { kind: 'warning', message: 'После предыдущего завершения работы обнаружены незавершённые служебные файлы. Наличие этих файлов само по себе не подтверждает целостность хранилища. Рекомендуется проверить резервную копию. Автоматическая очистка не выполняется.', canOpenFolder: true };
  }
  return null;
}

export function hasStorageBackup(status) {
  return status?.backupPresent === true;
}

export function friendlyBackendError(error) {
  const message = String(error?.message ?? error ?? '').toLowerCase();
  if (/pairing request is outside its validity interval/.test(message)) return 'Запрос истёк — создай новый на ноутбуке (втором ПК). На втором ПК отмените настройку запроса, откройте приглашение и создайте новый запрос.';
  if (/pairing.*fingerprint mismatch|membership controller fingerprint mismatch/.test(message)) return 'Запрос для другого ПК — открой актуальное приглашение. Создайте новый запрос на втором ПК.';
  if (/invalid.*(pairing|membership).*signature|non-canonical pairing|decode pairing request/.test(message)) return 'Подпись или формат файла не прошли проверку. Возьмите актуальный файл с нужного ПК и повторите открытие.';
  if (/для подключения нужен пустой/.test(message)) return 'Для получения нужен пустой локальный профиль. Сохраните зашифрованный экспорт существующих записей и создайте отдельный профиль.';
  if (/неверный формат или версия приглашения/.test(message)) return 'Неверный формат или версия приглашения — откройте новое приглашение с первого ПК.';
  if (/pairing code not found/.test(message)) return 'Код подключения не найден. Проверьте ввод или нажмите «Добавить устройство» на основном ПК для нового кода.';
  if (/pairing code expired/.test(message)) return 'Срок действия приглашения истёк. Нажмите «Добавить устройство» на основном ПК, чтобы получить новый код.';
  if (/pairing code already used/.test(message)) return 'Это одноразовое приглашение уже использовано или отменено. Создайте новый код на основном ПК.';
  if (/pairing not approved yet/.test(message)) return 'Основной ПК ещё не подтвердил запрос. Подтвердите устройство на основном ПК и повторите шаг.';
  if (/too many pairing attempts/.test(message)) return 'Слишком много попыток ввода кода. Подождите минуту и повторите попытку.';
  if (/lan invitation expired/.test(message)) return 'Срок действия локального приглашения (5 минут) истёк. Создайте новое приглашение на основном ПК.';
  if (/lan invitation not found/.test(message)) return 'Локальное приглашение не найдено. Проверьте короткий код или создайте новое приглашение на основном ПК.';
  if (/lan invitation already used/.test(message)) return 'Это локальное приглашение уже использовано или отменено. Создайте новое на основном ПК.';
  if (/owner confirmation required/.test(message)) return 'Основной ПК ещё не подтвердил подключение. Сверьте код сверки на основном ПК, подтвердите устройство и повторите шаг.';
  if (/unauthorized lan request/.test(message)) return 'Отклонено основным ПК: подпись устройства не прошла проверку или выбрано другое устройство.';
  if (/too many candidate devices/.test(message)) return 'Превышен лимит одновременных запросов к приглашению. Отмените приглашение и создайте новое.';
  if (/введите текст подсказки/.test(message)) return 'Введите текст подсказки или нажмите «Предложить фразу».';
  if (/не должна превышать 160 символов/.test(message)) return 'Подсказка к мастер-паролю не должна превышать 160 символов.';
  if (/недопустимые управляющие символы/.test(message)) return 'Подсказка содержит недопустимые управляющие символы. Используйте обычный текст.';
  if (/не должна содержать слова, начало, окончание/.test(message)) return 'Подсказка для экрана входа не должна содержать слова, первые/последние символы, последовательности цифр или фрагменты мастер-пароля. Выберите нейтральный образ.';
  if (/добавление подсказки в мастере восстановления запрещено/.test(message)) return 'Добавлять подсказку во время восстановления нельзя. Сначала войдите с новым мастер-паролем и настройте подсказку в разделе «Настройки».';
  if (/разблокируйте хранилище для управления подсказкой/.test(message)) return 'Разблокируйте хранилище, чтобы изменить или удалить подсказку.';
  if (/подтверждение аутентификатора отменено/.test(message)) return 'Подтверждение аутентификатора отменено. Файлы хранилища не изменены.';
  if (/не поддерживает webauthn prf/.test(message)) return 'Выбранный аутентификатор не поддерживает WebAuthn PRF. Используйте Windows Hello (Windows 11) или совместимый FIDO2-ключ.';
  if (/совместимый аутентификатор не найден/.test(message)) return 'Совместимый аутентификатор не найден или не подключён. Подключите ключ и повторите попытку.';
  if (/учётная запись аутентификатора не найдена|отозвана/.test(message)) return 'Зарегистрированный аутентификатор не найден или отозван на этом устройстве. Используйте ключ восстановления или две доли.';
  if (/восстановление с webauthn prf недоступно/.test(message)) return 'Восстановление через WebAuthn PRF недоступно на этой системе. Используйте ключ восстановления или две доли.';
  if (/восстановление с аутентификатором не настроено/.test(message)) return 'Восстановление с аутентификатором не настроено для выбранной копии хранилища.';
  if (/не удалось подтвердить зарегистрированный аутентификатор/.test(message)) return 'Не удалось подтвердить зарегистрированный аутентификатор для этого контейнера.';
  if (/название аутентификатора содержит недопустимые/.test(message)) return 'Название аутентификатора содержит недопустимые символы или превышает 80 символов.';
  if (/space belongs to another owner/.test(message)) return 'Это пространство синхронизации уже закреплено за другим владельцем.';
  if (/relay url must be an https origin/.test(message)) return 'Неверный адрес реле: укажите корректный HTTPS-адрес без пути и параметров (например, https://192.168.1.10:8443).';
  if (/invalid relay bearer token/.test(message)) return 'Неверный формат токена доступа: проверьте токен устройства.';
  if (/не найдены файлы частного реле/.test(message)) return 'В выбранной папке не найдены файлы частного реле (relay.sqlite или tls.crt). Выберите фактическую папку реле.';
  if (/файлы удалённого сервера находятся/.test(message)) return 'Файлы удалённого сервера находятся на компьютере администратора.';
  if (/папка локального реле ещё не выбрана/.test(message)) return 'Папка локального реле ещё не выбрана. Нажмите «Выбрать папку реле».';
  if (/выберите отдельную папку реле/.test(message)) return 'Выберите отдельную папку реле, не совпадающую с папкой хранилища паролей.';
  if (/режим «через сервер passwordsaver» не включён/.test(message)) return 'Режим «Через сервер PasswordSaver» не включён в этой сборке.';
  if (/введите токен доступа для второго устройства/.test(message)) return 'Введите токен доступа для второго устройства, полученный на основном ПК при переключении.';
  if (/сначала разрешите конфликты перед сменой/.test(message)) return 'Сначала разрешите конфликты перед сменой способа синхронизации.';
  if (/сначала получите недостающие зависимости на прежнем сервере/.test(message)) return 'Сначала получите недостающие зависимости на прежнем сервере.';
  if (/relay returned http status 401|relay unauthorized/.test(message)) {
    return 'Доступ к реле отклонён или истёк. Обновите токен в разделе «Исправить доступ или доверие TLS для этого реле» и повторите шаг «Сверить с HTTPS-реле».';
  }
  if (/x509|tls|certificate/.test(message)) {
    return 'Не удалось проверить TLS-сертификат реле. Обновите доверенный CA в разделе «Исправить доступ или доверие TLS для этого реле» и повторите шаг «Сверить с HTTPS-реле».';
  }
  if (/context deadline exceeded|connection refused|connection reset|unexpected eof|\beof\b|broken pipe|timeout|dial tcp|relay retirement interrupted|interrupted|network/.test(message)) {
    return 'Соединение с HTTPS-реле прервано. Проверьте сеть и доступность реле, затем повторите текущий шаг сверки или обмена; локальная очередь сохранена.';
  }
  if (/exchange session is paused/.test(message)) return 'Обмен приостановлен. Снимите паузу и повторите действие.';
  if (/сначала отключите обмен и экспортируйте рабочую копию v3/.test(message)) return 'Операция недоступна при активной рабочей копии v3. Сначала отключите обмен и экспортируйте копию через «Устройства».';
  if (/двухфакторная аутентификация уже включена/.test(message)) return 'Двухфакторная аутентификация уже включена для этого хранилища.';
  if (/двухфакторная аутентификация не включена/.test(message)) return 'Двухфакторная аутентификация не включена для этого хранилища.';
  if (/подтверждение сброса 2fa истекло/.test(message)) return 'Срок подтверждения сброса 2FA истёк. Повторите проверку данных доступа.';
  if (/подтверждение восстановления рабочей копии v3 истекло/.test(message)) return 'Срок подтверждения восстановления рабочей копии v3 истёк. Повторите проверку ключа или долей.';
  if (/активную операцию обмена устройств/.test(message)) return 'Сначала завершите или отмените активный обмен устройств, затем повторите настройку ключа восстановления v3.';
  if (/рабочая копия v3 не обнаружена/.test(message)) return 'Рабочая копия v3 не обнаружена. Используйте стандартное восстановление локального хранилища v2.';
  if (/недопустимая схема url|адрес сайта \(url\)|корректный адрес сайта/.test(message)) return 'Укажите корректный адрес сайта (поддерживаются только http:// и https://, до 512 символов).';
  if (/заметки не должны превышать|заметки содержат недопустимые/.test(message)) return 'Заметки не должны превышать 4000 символов и содержать управляющие символы.';
  if (/некорректная ссылка otpauth|поддерживаются только totp-секреты|некорректный секрет totp/.test(message)) return 'Проверьте секрет TOTP: укажите корректный ключ Base32 (от 16 символов) или ссылку otpauth://totp/...';
  if (/csv-файл превышает допустимый размер/.test(message)) return 'CSV-файл слишком большой (лимит — 4 МБ и 5000 записей). Разделите экспорт на части.';
  if (/в csv-файле не найдена колонка с паролем/.test(message)) return 'В CSV-файле не найдена колонка с паролем (password / login_password). Проверьте формат экспорта.';
  if (/в csv-файле не найдено подходящих записей/.test(message)) return 'В выбранном CSV-файле не найдено записей с паролями для импорта.';
  if (/предпросмотр csv-импорта истёк/.test(message)) return 'Срок предпросмотра CSV-импорта истёк. Выберите файл заново.';
  if (/сессия настройки 2fa не найдена или истекла/.test(message)) return 'Сессия настройки 2FA истекла. Сгенерируйте новый QR-код и повторите подтверждение.';
  if (/replica generation changed|exchange session changed|invalid replica reconnect confirmation/.test(message)) {
    return 'Поколение реплики или сессия изменились. Ожидающее действие сброшено — повторите шаг «Сверить с HTTPS-реле» и проверьте новый результат.';
  }
  if (/relay log does not match|invalid relay response/.test(message)) {
    return 'Журнал HTTPS-реле не совпал с ожидаемым префиксом. Проверьте доступ к реле и повторите шаг «Сверить с HTTPS-реле».';
  }
  if (/checkpoint differs from the verified relay prefix|снимок содержит правки сверх проверенного курсора/.test(message)) return 'Снимок содержит правки сверх проверенного курсора. Сначала завершите штатный обмен и повторите экспорт.';
  if (/invalid reconnect checkpoint/.test(message)) return 'Контрольная точка не прошла проверку подписи или текущего состава устройств. Выберите новый файл с доверенного подключённого устройства.';
  if (/выбранная копия уже совпадает/.test(message)) return 'Эта копия уже совпадает с основным хранилищем.';
  if (/target file already exists|уже существует|file exists/.test(message)) return 'Файл уже существует. Выберите новое имя; существующая копия не перезаписывается.';
  if (/результат восстановления не подтверждён/.test(message)) return 'Результат восстановления не подтверждён. Проверьте основной файл и резервную копию перед повторной попыткой.';
  if (/unsupported vault format|unsupported.*algorithm/.test(message)) return 'Формат или алгоритм выбранной копии не поддерживается. Файлы хранилища не изменены.';
  if (/выберите файл вне папки/.test(message)) return 'Выберите файл вне папки активного хранилища.';
  if (/выбранная копия изменилась|хранилище изменилось|confirmation.*expired|подтверждение.*истекло/.test(message)) return 'Файлы изменились или подтверждение истекло. Выберите копию и повторите проверку.';
  if (/authentication failed|incorrect .*master password|wrong.*password|неверный мастер-пароль/.test(message)) {
    return 'Мастер-пароль неверен или данные хранилища повреждены.';
  }
  if (/password.*(12 characters|12 symbols|at least 12)|парол.*(12 символ|12 знак)/.test(message)) {
    return 'Для контейнера v2 нужен мастер-пароль не короче 12 символов. Исходное хранилище v1 осталось без изменений.';
  }
  if (/неверный код 2fa|2fa verification failed|invalid.*totp|storage migration totp/.test(message)) {
    return 'Неверный код двухфакторной аутентификации.';
  }
  if (/activation challenge.*expired|confirmation.*expired|activation.*denied/.test(message)) {
    return 'Срок подтверждения истёк. Повторно проверьте хранилище и начните подтверждение заново.';
  }
  if (/stale|source changed|changed outside this session/.test(message)) {
    return 'Данные изменились после подготовки. Обновите проверку и повторите операцию.';
  }
  if (/commit is uncertain|synchronization.*uncertain|directory sync/.test(message)) {
    return 'Результат записи не удалось подтвердить. Проверьте состояние хранилища перед повтором.';
  }
  if (/no space left|disk full|not enough space|ошибка 112/.test(message)) {
    return 'Недостаточно места для безопасной записи хранилища.';
  }
  if (/unfinished vault write/.test(message)) {
    return 'Обнаружена незавершённая запись. Сохраните копию папки хранилища для анализа; создание нового хранилища заблокировано.';
  }
  if (/selected directory contains no vault files/.test(message)) {
    return 'В выбранной папке нет файлов хранилища PasswordSaver.';
  }
  if (/different vault files exist|storage.*conflict|conflict.*storage/.test(message)) {
    return 'Найдены разные копии хранилища. Приложение остановило вход и ничего не перезаписало.';
  }
  if (/explicitly moved|storage migration.*expired|storage.*changed/.test(message)) {
    return 'Перенос хранилища не завершён или подтверждение истекло. Исходная копия сохранена; начните проверку заново.';
  }
  if (/ambiguous|selector state is damaged|unknown.*format/.test(message)) {
    return 'Состояние формата хранилища повреждено или неоднозначно. Автоматического перехода между форматами не будет.';
  }
  if (/v2.*(missing|damaged|invalid)|active v2.*file/.test(message)) {
    return 'Активный контейнер v2 отсутствует или повреждён. Данные v1 автоматически не открываются.';
  }
  return 'Операция не выполнена. Проверьте ввод и состояние хранилища.';
}

// Clipboard reads can be denied by the OS/browser. In that case, leave its
// current contents untouched rather than risking erasing a newer copy.
export async function clearClipboardIfUnchanged(clipboard, expected) {
  const current = await clipboard.readText();
  if (current !== expected) return false;
  await clipboard.writeText('');
  return true;
}

export function createClipboardController(clipboard, seconds, onError = () => {}) {
  let timer;
  let generation = 0;
  return {
    async copy(value) {
      const current = ++generation;
      clearTimeout(timer);
      try {
        await clipboard.writeText(value);
        if (current !== generation) {
          // Cancelled while writeText was in flight (e.g. session locked):
          // remove only if still unchanged so newer user clipboard text survives.
          try { await clearClipboardIfUnchanged(clipboard, value); } catch { /* ignore */ }
          return false;
        }
        timer = setTimeout(async () => {
          if (current !== generation) return;
          try {
            if (await clearClipboardIfUnchanged(clipboard, value)) generation++;
          } catch (error) { onError(error); }
        }, seconds * 1000);
        return true;
      } catch (error) { onError(error); return false; }
    },
    cancel() { generation++; clearTimeout(timer); },
  };
}

// Native directory choices and prepared migrations carry short-lived backend
// capabilities. A late result must be cancelled, never applied to a new flow.
export async function resolveCapabilityForGeneration(request, guard, generation, discard, apply) {
  const result = await request;
  if (!guard.isCurrent(generation)) {
    try { await discard(result); } catch { /* expired/already cancelled */ }
    return false;
  }
  apply(result);
  return true;
}
