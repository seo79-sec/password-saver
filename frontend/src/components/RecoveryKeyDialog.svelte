<script>
  import { createEventDispatcher, onDestroy, onMount } from 'svelte';
  import Modal from './Modal.svelte';
  import { friendlyBackendError } from '../security.js';
  import {
    CreateRecoveryKeyShares, VerifyRecoveryKey, VerifyRecoveryKeyShares, DisableRecoveryKey, PrepareRecoveryKeyReset, PrepareRecoverySharesReset,
    ConfirmRecoveryKeyReset, ConfirmRecoveryKeyResetWithHint, CancelRecoveryKeyReset, IsLocked, GenerateMasterPasswordHint,
    GetAuthRecoveryStatus, RegisterAuthRecovery, DisableAuthRecovery, PrepareAuthRecoveryReset,
    PrepareTwoFAResetByKey, PrepareTwoFAResetByShares, PrepareTwoFAResetByAuth, ConfirmTwoFAReset, CancelTwoFAReset,
    TouchActivity,
  } from '../../wailsjs/go/main/App.js';

  export let recover = false;
  export let resetTwoFA = false;
  export let totpEnabled = false;
  export let hasExistingHint = false;
  const dispatch = createEventDispatcher();
  const MAX_HINT_RUNES = 160;
  const hintThemes = [
    { id: 'random', label: 'Случайный нейтральный образ' },
    { id: 'nature', label: 'Природа и пейзаж' },
    { id: 'travel', label: 'Путешествия и места' },
    { id: 'home', label: 'Дом и повседневные вещи' },
    { id: 'books', label: 'Книги, музыка и образы' },
    { id: 'memory', label: 'Личная ассоциация' },
  ];
  let action = 'create';
  let password = '';
  let confirmation = '';
  let code = '';
  let key = '';
  let authLabel = '';
  let authStatus = null;
  let printedShares = [];
  let firstShare = '';
  let secondShare = '';
  let inputMode = recover ? 'key' : 'shares';
  let fromBackup = false;
  let token = '';
  let resetHintAction = 'delete';
  let resetHintTheme = 'random';
  let resetHintText = '';
  let resetHintConfirmFinal = false;
  let resetHintConfirmLogin = false;
  let busy = false;
  let alive = true;
  let message = '';
  let error = '';
  let keepaliveTimer = null;

  $: lockedFlow = recover || resetTwoFA;

  async function suggestResetHint() {
    if (busy) return;
    try {
      const phrase = await GenerateMasterPasswordHint(resetHintTheme);
      if (alive && phrase) {
        resetHintText = phrase;
        resetHintConfirmFinal = false;
      }
    } catch { /* Non-fatal if unavailable in synthetic bridge. */ }
  }

  function unsetCredentials() {
    password = confirmation = code = key = firstShare = secondShare = '';
  }

  async function refreshAuthStatus() {
    if (typeof GetAuthRecoveryStatus !== 'function') return;
    try {
      const status = await GetAuthRecoveryStatus();
      if (alive && status) {
        authStatus = status;
        if (!authLabel && status.label) authLabel = status.label;
      }
    } catch { /* Non-fatal if unavailable in synthetic bridge. */ }
  }

  onMount(() => {
    refreshAuthStatus();
    if (!recover && !resetTwoFA) {
      keepaliveTimer = setInterval(() => {
        if (alive) {
          Promise.resolve().then(() => TouchActivity()).catch(() => {});
        }
      }, 20000);
    }
  });

  function cancelToken(value) {
    if (!value) return;
    if (resetTwoFA) {
      CancelTwoFAReset(value).catch(() => {});
    } else {
      CancelRecoveryKeyReset(value).catch(() => {});
    }
  }

  onDestroy(() => {
    alive = false;
    if (keepaliveTimer) {
      clearInterval(keepaliveTimer);
      keepaliveTimer = null;
    }
    cancelToken(token);
    token = '';
    printedShares.fill('');
    printedShares = [];
    unsetCredentials();
  });

  function chooseAction(event) {
    action = event.currentTarget.value;
    unsetCredentials();
    error = message = '';
  }

  function formatError(failure) {
    const text = String(failure?.message ?? failure ?? '');
    if (text.includes('invalid recovery shares')) return 'Введите две разные доли одного комплекта без ошибок. Проверьте номер версии и все символы.';
    if (text.includes('ключ восстановления не был настроен')) return 'Для этой версии хранилища ключ восстановления не настроен.';
    if (text.includes('не удалось аутентифицировать ключ восстановления')) return 'Не удалось проверить ключ и контейнер. Проверьте ключ для выбранной версии хранилища.';
    if (text.includes('основной файл доступен')) return 'Основной файл доступен. Снимите отметку о восстановлении из резервной копии.';
    if (text.includes('результат операции с ключом восстановления не подтверждён')) {
      return 'Результат записи не подтверждён. Проверьте вход перед повтором. Если основной файл не открывается, проверьте вход из резервной копии.';
    }
    if (text.includes('подтверждение восстановления по ключу истекло')) return 'Подтверждение истекло. Начните проверку заново.';
    if (text.includes('подтверждение сброса 2FA истекло')) return 'Подтверждение сброса 2FA истекло. Начните проверку заново.';
    if (text.includes('не совпадают')) return 'Новый мастер-пароль и подтверждение не совпадают.';
    if (text.includes('слишком много неверных кодов')) return 'Слишком много неверных кодов TOTP. Повторите попытку позже.';
    return friendlyBackendError(failure);
  }

  async function submit() {
    const needsKeyOrShares = (lockedFlow && inputMode !== 'authenticator') || (!lockedFlow && action === 'verify');
    if (busy || token || !password || (needsKeyOrShares && (inputMode === 'shares' ? !firstShare || !secondShare : !key))) return;
    busy = true;
    error = message = '';
    try {
      const pending = resetTwoFA
        ? (inputMode === 'authenticator'
          ? PrepareTwoFAResetByAuth(password)
          : inputMode === 'shares'
            ? PrepareTwoFAResetByShares(password, firstShare, secondShare)
            : PrepareTwoFAResetByKey(password, key.trim()))
        : recover
          ? (inputMode === 'authenticator'
            ? PrepareAuthRecoveryReset(code, password, confirmation, fromBackup)
            : inputMode === 'shares'
              ? PrepareRecoverySharesReset(firstShare, secondShare, code, password, confirmation, fromBackup)
              : PrepareRecoveryKeyReset(key.trim(), code, password, confirmation, fromBackup))
          : action === 'create' ? CreateRecoveryKeyShares(password, code)
          : action === 'verify' ? (inputMode === 'shares'
            ? VerifyRecoveryKeyShares(password, code, firstShare, secondShare)
            : VerifyRecoveryKey(password, code, key.trim()))
          : action === 'auth-register' ? RegisterAuthRecovery(password, code, authLabel.trim())
          : action === 'auth-disable' ? DisableAuthRecovery(password, code)
          : DisableRecoveryKey(password, code);
      unsetCredentials();
      const result = await pending;
      if (!alive) { if (lockedFlow) cancelToken(result); else if (Array.isArray(result)) result.fill(''); return; }
      if (lockedFlow) token = result;
      else if (action === 'create') printedShares = result;
      else if (action === 'auth-register') {
        authStatus = result || authStatus;
        if (result?.label) authLabel = result.label;
        message = `Аутентификатор «${result?.label || 'WebAuthn PRF'}» подключён для восстановления этого хранилища.`;
      } else if (action === 'auth-disable') {
        await refreshAuthStatus();
        message = 'Восстановление с аутентификатором отключено.';
      } else {
        message = action === 'verify' ? 'Ключ подходит к текущему хранилищу.' : 'Восстановление по ключу отключено.';
      }
    } catch (failure) {
      if (!alive) return;
      error = formatError(failure);
      if (!lockedFlow) {
        try {
          if (await IsLocked() && alive) dispatch('locked', error);
        } catch { /* Keep diagnostic feedback if the lock status is unavailable. */ }
      }
    } finally {
      if (alive) { busy = false; unsetCredentials(); }
    }
  }

  async function confirmReset() {
    if (!token || busy) return;
    if (resetTwoFA) {
      busy = true;
      error = '';
      const confirmationToken = token;
      try {
        await ConfirmTwoFAReset(confirmationToken);
        if (alive) dispatch('twofaReset');
      } catch (failure) {
        if (alive) error = formatError(failure);
      } finally {
        if (alive) { cancelToken(confirmationToken); token = ''; busy = false; }
      }
      return;
    }

    const trimmedHint = resetHintText.trim();
    if (resetHintAction === 'set') {
      if (!trimmedHint) {
        error = 'Введите новую нейтральную подсказку или выберите удаление прежней.';
        return;
      }
      if ([...trimmedHint].length > MAX_HINT_RUNES) {
        error = `Подсказка не должна превышать ${MAX_HINT_RUNES} символов.`;
        return;
      }
      if (!resetHintConfirmFinal || !resetHintConfirmLogin) {
        error = 'Подтвердите окончательный текст новой подсказки и её отображение на экране входа.';
        return;
      }
    }
    busy = true;
    error = '';
    const confirmationToken = token;
    try {
      if ((resetHintAction === 'set' || hasExistingHint) && typeof ConfirmRecoveryKeyResetWithHint === 'function') {
        await ConfirmRecoveryKeyResetWithHint(confirmationToken, resetHintAction, resetHintAction === 'set' ? trimmedHint : '');
      } else {
        await ConfirmRecoveryKeyReset(confirmationToken);
      }
      if (alive) dispatch('reset');
    } catch (failure) {
      if (alive) error = formatError(failure);
    } finally {
      if (alive) { cancelToken(confirmationToken); token = ''; busy = false; }
    }
  }
</script>

<Modal title={resetTwoFA ? 'Сброс 2FA (TOTP)' : recover ? 'Восстановление по ключу' : 'Ключ восстановления'} {busy} on:close>
  {#if printedShares.length}
    <p>Сохраните все три доли раздельно, вне этого компьютера. Любые две разные доли одного комплекта восстанавливают доступ. PasswordSaver показывает их один раз.</p>
    {#each printedShares as share, i}
      <label>Доля {i + 1} из 3
        <textarea class="key-display" rows="2" value={share} readonly autocomplete="off" spellcheck="false" />
      </label>
    {/each}
    <p class="muted">Не храните две доли вместе или рядом с зашифрованными копиями. Замена комплекта отменяет прежний способ восстановления текущего хранилища.</p>
  {:else if token && resetTwoFA}
    <p>Мастер-пароль и фактор восстановления проверены. Подтвердите отключение двухфакторной защиты (TOTP) и очистку старых резервных кодов 2FA.</p>
    <p class="muted">Настроенные способы восстановления (ключ/доли и аутентификатор) и все ваши записи сохранятся. После входа вы сможете снова включить TOTP на новом устройстве.</p>
  {:else if token}
    <p>Контейнер и данные доступа проверены. Подтвердите запись нового мастер-пароля. Использованный ключ перестанет открывать текущее хранилище — после входа настройте новый способ восстановления в «Настройки → Ключ восстановления».</p>
    {#if fromBackup}<p class="warning-text">Записи и настройки TOTP будут восстановлены из .bak. Изменения, сделанные после этой копии, могут отсутствовать.</p>{/if}
    <fieldset class="reset-hint-box" disabled={busy}>
      <legend>Подсказка к новому мастер-паролю</legend>
      <label class="backup-choice">
        <input type="radio" name="reset-hint-action" value="delete" bind:group={resetHintAction} />
        <span>Удалить прежнюю подсказку с экрана входа</span>
      </label>
      <label class="backup-choice">
        <input type="radio" name="reset-hint-action" value="separate" bind:group={resetHintAction} />
        <span>Подобрать новую мнемонику для отдельной памятки (удалить прежнюю с экрана входа)</span>
      </label>
      <label class="backup-choice">
        <input type="radio" name="reset-hint-action" value="set" bind:group={resetHintAction} />
        <span>Подтвердить новую нейтральную подсказку для экрана входа</span>
      </label>
      {#if resetHintAction === 'separate' || resetHintAction === 'set'}
        <div class="reset-hint-gen">
          <select aria-label="Тема подсказки при сбросе" bind:value={resetHintTheme} disabled={busy}>
            {#each hintThemes as t}<option value={t.id}>{t.label}</option>{/each}
          </select>
          <button type="button" class="secondary-button" disabled={busy} on:click={suggestResetHint}>Предложить фразу</button>
        </div>
        <label>Новая подсказка (обычный текст, до {MAX_HINT_RUNES} символов)
          <input type="text" maxlength={MAX_HINT_RUNES} bind:value={resetHintText} on:input={() => resetHintConfirmFinal = false} autocomplete="off" disabled={busy} />
        </label>
      {/if}
      {#if resetHintAction === 'set'}
        <p class="warning-text">Эту подсказку увидит любой, кто откроет окно входа на этом компьютере. Не включайте части пароля.</p>
        <label class="backup-choice">
          <input type="checkbox" bind:checked={resetHintConfirmFinal} />
          <span>Подтверждаю окончательный текст новой подсказки</span>
        </label>
        <label class="backup-choice">
          <input type="checkbox" bind:checked={resetHintConfirmLogin} />
          <span>Понимаю, что подсказка будет видна на экране входа этого компьютера</span>
        </label>
      {/if}
    </fieldset>
  {:else}
    <form id="recovery-key-form" on:submit|preventDefault={submit}>
      {#if resetTwoFA}
        <p>Чтобы сбросить потерянный TOTP без снижения уровня защиты, подтвердите <strong>оба фактора</strong>: текущий мастер-пароль и заранее настроенный способ восстановления (две доли, ключ или аутентификатор).</p>
      {:else if recover}
        <p>Выберите сохранённый ключ, две разные доли одного комплекта или заранее подключённый аутентификатор. Без заранее сохранённых данных восстановить доступ невозможно.</p>
        <label class="backup-choice">
          <input type="checkbox" bind:checked={fromBackup} disabled={busy} />Использовать .bak, если основной файл отсутствует или повреждён
        </label>
      {:else}
        <label>Действие
          <select value={action} on:change={chooseAction} disabled={busy}>
            <option value="create">Выпустить или заменить три доли (2 из 3)</option>
            <option value="verify">Проверить сохранённый ключ</option>
            <option value="disable">Отключить восстановление по ключу</option>
            <option value="auth-register">Подключить или заменить аутентификатор (Windows Hello / FIDO2)</option>
            <option value="auth-disable">Отключить восстановление с аутентификатором</option>
          </select>
        </label>
        {#if action === 'auth-register' || action === 'auth-disable'}
          <div class="auth-status-note">
            {#if authStatus?.configured}
              <p>Подключённый аутентификатор: <strong>{authStatus.label || 'WebAuthn PRF'}</strong>.</p>
            {:else}
              <p class="muted">Аутентификатор для этого хранилища пока не подключён.</p>
            {/if}
            {#if authStatus && !authStatus.prfApiReady}
              <p class="warning-text">На этой системе WebAuthn PRF недоступен. Существующие способы (ключ и две доли) продолжают работать.</p>
            {:else}
              <p class="muted">Подключение, замена или удаление аутентификатора не затрагивает существующий ключ восстановления и доли Шамира. Поддерживаются только локальные профили v2.</p>
            {/if}
          </div>
          {#if action === 'auth-register'}
            <label>Название аутентификатора (необязательно)
              <input type="text" maxlength="80" bind:value={authLabel} placeholder="Например, Windows Hello или YubiKey 5C" autocomplete="off" disabled={busy} />
            </label>
          {/if}
        {:else if action !== 'verify'}
          <p class="muted">Ранее экспортированные копии и диагностические архивы остаются читаемыми с прежними данными доступа.</p>
        {/if}
      {/if}
      {#if lockedFlow || action === 'verify'}
        <label>Способ восстановления
          <select bind:value={inputMode} on:change={() => { unsetCredentials(); error = message = ''; }} disabled={busy}>
            <option value="shares">Восстановить по двум долям</option>
            <option value="key">Одиночный ключ (прежний режим)</option>
            {#if lockedFlow}
              <option value="authenticator">Восстановить через аутентификатор (Windows Hello / FIDO2)</option>
            {/if}
          </select>
        </label>
        {#if inputMode === 'authenticator' && lockedFlow}
          <div class="auth-status-note">
            {#if authStatus?.configured || authStatus?.backupConfigured}
              <p>Будет запрошено подтверждение зарегистрированного аутентификатора: <strong>{authStatus.label || 'WebAuthn PRF'}</strong>.</p>
            {:else}
              <p class="muted">Система запросит подтверждение аутентификатора, ранее привязанного к выбранной копии хранилища.</p>
            {/if}
            {#if recover}
              <p class="muted">Код TOTP или резервный код 2FA не используется для расшифровки контейнера, но проверяется отдельно, если 2FA включена.</p>
            {/if}
          </div>
        {:else if inputMode === 'shares'}
          <label>Первая доля
            <input type="password" bind:value={firstShare} autocomplete="off" maxlength="78" spellcheck="false" disabled={busy} />
          </label>
          <label>Вторая доля
            <input type="password" bind:value={secondShare} autocomplete="off" maxlength="78" spellcheck="false" disabled={busy} />
          </label>
        {:else}
          <label>Сохранённый ключ восстановления
            <input type="password" bind:value={key} autocomplete="off" maxlength="80" disabled={busy} />
          </label>
        {/if}
      {/if}
      <label>{recover ? 'Новый мастер-пароль' : 'Текущий мастер-пароль'}
        <input type="password" bind:value={password} autocomplete={recover ? 'new-password' : 'current-password'} disabled={busy} />
      </label>
      {#if recover}
        <label>Повторите новый мастер-пароль
          <input type="password" bind:value={confirmation} autocomplete="new-password" disabled={busy} />
        </label>
      {/if}
      {#if recover}
        <label>Код TOTP выбранной версии, если он включён (или резервный код XXXX-XXXX)
          <input type="text" maxlength="16" placeholder="6 цифр или XXXX-XXXX" bind:value={code} autocomplete="one-time-code" disabled={busy} />
        </label>
      {:else if !resetTwoFA && totpEnabled}
        <label>Код TOTP
          <input type="text" inputmode="numeric" maxlength="6" bind:value={code} autocomplete="one-time-code" disabled={busy} />
        </label>
      {/if}
    </form>
  {/if}
  {#if error}<p class="error" role="alert">{error}</p>{/if}
  {#if message}<p role="status">{message}</p>{/if}
  <div class="dialog-buttons">
    <button class="secondary-button" disabled={busy} on:click={() => dispatch('close')}>{printedShares.length ? 'Готово' : 'Отмена'}</button>
    {#if token}
      <button class="primary-button" disabled={busy} on:click={confirmReset}>
        {resetTwoFA ? 'Подтвердить сброс 2FA' : 'Подтвердить смену пароля'}
      </button>
    {:else if !printedShares.length}
      <button type="submit" form="recovery-key-form" class="primary-button"
        disabled={busy || !password || (((lockedFlow && inputMode !== 'authenticator') || (!lockedFlow && action === 'verify')) && (inputMode === 'shares' ? !firstShare || !secondShare : !key)) || (recover && !confirmation)}>
        {busy ? 'Проверка…' : resetTwoFA ? (inputMode === 'authenticator' ? 'Подтвердить аутентификатор и подготовить' : 'Проверить и подготовить сброс 2FA') : recover ? (inputMode === 'authenticator' ? 'Подтвердить аутентификатор и подготовить' : 'Проверить и подготовить') : action === 'create' ? 'Выпустить три доли' : action === 'verify' ? 'Проверить ключ' : action === 'auth-register' ? 'Подключить аутентификатор' : action === 'auth-disable' ? 'Отключить аутентификатор' : 'Отключить ключ'}
      </button>
    {/if}
  </div>
</Modal>

<style>
  .backup-choice { display: flex; flex-direction: row; align-items: flex-start; gap: 8px; }
  .backup-choice input { width: auto; margin-top: 3px; }
  .key-display { font-family: monospace; width: 100%; resize: none; overflow-wrap: anywhere; }
  .reset-hint-box { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin: 10px 0; display: grid; gap: 8px; }
  .reset-hint-gen { display: grid; grid-template-columns: 1fr auto; gap: 8px; }
  .auth-status-note { border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; margin: 8px 0; font-size: 0.92em; }
  .auth-status-note p { margin: 4px 0; }
</style>
