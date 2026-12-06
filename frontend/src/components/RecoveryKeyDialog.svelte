<script>
  import { createEventDispatcher, onDestroy } from 'svelte';
  import Modal from './Modal.svelte';
  import { friendlyBackendError } from '../security.js';
  import {
    CreateRecoveryKeyShares, VerifyRecoveryKey, VerifyRecoveryKeyShares, DisableRecoveryKey, PrepareRecoveryKeyReset, PrepareRecoverySharesReset,
    ConfirmRecoveryKeyReset, CancelRecoveryKeyReset, IsLocked,
  } from '../../wailsjs/go/main/App.js';

  export let recover = false;
  export let totpEnabled = false;
  const dispatch = createEventDispatcher();
  let action = 'create';
  let password = '';
  let confirmation = '';
  let code = '';
  let key = '';
  let printedShares = [];
  let firstShare = '';
  let secondShare = '';
  let inputMode = recover ? 'key' : 'shares';
  let fromBackup = false;
  let token = '';
  let busy = false;
  let alive = true;
  let message = '';
  let error = '';

  function unsetCredentials() {
    password = confirmation = code = key = firstShare = secondShare = '';
  }

  function cancelToken(value) {
    if (value) CancelRecoveryKeyReset(value).catch(() => {});
  }

  onDestroy(() => {
    alive = false;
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
    if (text.includes('не совпадают')) return 'Новый мастер-пароль и подтверждение не совпадают.';
    if (text.includes('слишком много неверных кодов')) return 'Слишком много неверных кодов TOTP. Повторите попытку позже.';
    return friendlyBackendError(failure);
  }

  async function submit() {
    if (busy || token || !password || ((recover || action === 'verify') && (inputMode === 'shares' ? !firstShare || !secondShare : !key))) return;
    busy = true;
    error = message = '';
    try {
      const pending = recover ? (inputMode === 'shares'
        ? PrepareRecoverySharesReset(firstShare, secondShare, code, password, confirmation, fromBackup)
        : PrepareRecoveryKeyReset(key.trim(), code, password, confirmation, fromBackup))
        : action === 'create' ? CreateRecoveryKeyShares(password, code)
        : action === 'verify' ? (inputMode === 'shares'
          ? VerifyRecoveryKeyShares(password, code, firstShare, secondShare)
          : VerifyRecoveryKey(password, code, key.trim()))
        : DisableRecoveryKey(password, code);
      unsetCredentials();
      const result = await pending;
      if (!alive) { if (recover) cancelToken(result); else if (Array.isArray(result)) result.fill(''); return; }
      if (recover) token = result;
      else if (action === 'create') printedShares = result;
      else message = action === 'verify' ? 'Ключ подходит к текущему хранилищу.' : 'Восстановление по ключу отключено.';
    } catch (failure) {
      if (!alive) return;
      error = formatError(failure);
      if (!recover) {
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
    busy = true;
    error = '';
    const confirmationToken = token;
    try {
      await ConfirmRecoveryKeyReset(confirmationToken);
      if (alive) dispatch('reset');
    } catch (failure) {
      if (alive) error = formatError(failure);
    } finally {
      if (alive) { cancelToken(confirmationToken); token = ''; busy = false; }
    }
  }
</script>

<Modal title={recover ? 'Восстановление по ключу' : 'Ключ восстановления'} {busy} on:close>
  {#if printedShares.length}
    <p>Сохраните все три доли раздельно, вне этого компьютера. Любые две разные доли одного комплекта восстанавливают доступ. PasswordSaver показывает их один раз.</p>
    {#each printedShares as share, i}
      <label>Доля {i + 1} из 3
        <textarea class="key-display" rows="2" value={share} readonly autocomplete="off" spellcheck="false" />
      </label>
    {/each}
    <p class="muted">Не храните две доли вместе или рядом с зашифрованными копиями. Замена комплекта отменяет прежний способ восстановления текущего хранилища.</p>
  {:else if token}
    <p>Контейнер и данные доступа проверены. Подтвердите запись нового мастер-пароля. Использованный ключ перестанет открывать текущее хранилище.</p>
    {#if fromBackup}<p class="warning-text">Записи и настройки TOTP будут восстановлены из .bak. Изменения, сделанные после этой копии, могут отсутствовать.</p>{/if}
  {:else}
    <form id="recovery-key-form" on:submit|preventDefault={submit}>
      {#if recover}
        <p>Выберите сохранённый ключ или две разные доли одного комплекта. Без заранее сохранённых данных восстановить доступ невозможно.</p>
        <label class="backup-choice">
          <input type="checkbox" bind:checked={fromBackup} disabled={busy} />Использовать .bak, если основной файл отсутствует или повреждён
        </label>
      {:else}
        <label>Действие
          <select value={action} on:change={chooseAction} disabled={busy}>
            <option value="create">Выпустить или заменить три доли (2 из 3)</option>
            <option value="verify">Проверить сохранённый ключ</option>
            <option value="disable">Отключить восстановление по ключу</option>
          </select>
        </label>
        {#if action !== 'verify'}
          <p class="muted">Ранее экспортированные копии и диагностические архивы остаются читаемыми с прежними данными доступа.</p>
        {/if}
      {/if}
      {#if recover || action === 'verify'}
        <label>Способ восстановления
          <select bind:value={inputMode} on:change={() => { unsetCredentials(); error = message = ''; }} disabled={busy}>
            <option value="shares">Восстановить по двум долям</option>
            <option value="key">Одиночный ключ (прежний режим)</option>
          </select>
        </label>
        {#if inputMode === 'shares'}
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
      {#if recover || totpEnabled}
        <label>{recover ? 'Код TOTP выбранной версии, если он включён' : 'Код TOTP'}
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
      <button class="primary-button" disabled={busy} on:click={confirmReset}>Подтвердить смену пароля</button>
    {:else if !printedShares.length}
      <button type="submit" form="recovery-key-form" class="primary-button"
        disabled={busy || !password || ((recover || action === 'verify') && (inputMode === 'shares' ? !firstShare || !secondShare : !key)) || (recover && !confirmation)}>
        {busy ? 'Проверка…' : recover ? 'Проверить и подготовить' : action === 'create' ? 'Выпустить три доли' : action === 'verify' ? 'Проверить ключ' : 'Отключить ключ'}
      </button>
    {/if}
  </div>
</Modal>

<style>
  .backup-choice { display: flex; flex-direction: row; align-items: flex-start; gap: 8px; }
  .key-display { font-family: monospace; width: 100%; resize: none; overflow-wrap: anywhere; }
</style>
