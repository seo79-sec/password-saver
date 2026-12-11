<script>
  import { createEventDispatcher, onMount, onDestroy } from 'svelte';
  import Modal from './Modal.svelte';
  import { friendlyBackendError } from '../security.js';
  import {
    ListMasterPasswordHintThemes,
    GenerateMasterPasswordHint,
    GetMasterPasswordHintStatus,
    SetMasterPasswordHint,
    DeleteMasterPasswordHint,
  } from '../../wailsjs/go/main/App.js';

  // mode: 'settings' (unlocked profile management) | 'setup' (new v2 vault creation)
  export let mode = 'settings';
  export let totpEnabled = false;
  export let initialAction = 'separate';
  export let initialText = '';

  const dispatch = createEventDispatcher();
  const MAX_HINT_RUNES = 160;

  let themes = [
    { id: 'random', label: 'Случайный нейтральный образ' },
    { id: 'nature', label: 'Природа и пейзаж' },
    { id: 'travel', label: 'Путешествия и места' },
    { id: 'home', label: 'Дом и повседневные вещи' },
    { id: 'books', label: 'Книги, музыка и образы' },
    { id: 'memory', label: 'Личная ассоциация' },
  ];
  let selectedTheme = 'random';
  let hintText = initialText || '';
  let storageMode = initialAction === 'set' ? 'login-visible' : 'separate';
  let confirmFinal = false;
  let confirmLoginExposure = false;
  let password = '';
  let totpCode = '';
  let currentStatus = { configured: false, mode: 'none', text: '' };
  let busy = false;
  let alive = true;
  let error = '';
  let message = '';

  $: runeCount = [...hintText].length;
  $: trimmedHint = hintText.trim();

  function clearSecrets() {
    password = '';
    totpCode = '';
  }

  onMount(async () => {
    try {
      const loaded = await ListMasterPasswordHintThemes();
      if (alive && Array.isArray(loaded) && loaded.length > 0) {
        themes = loaded;
      }
    } catch { /* Keep built-in fallback list. */ }
    if (mode === 'settings') {
      try {
        const status = await GetMasterPasswordHintStatus();
        if (alive && status) {
          currentStatus = status;
          if (status.configured && status.text) {
            hintText = status.text;
            storageMode = 'login-visible';
          }
        }
      } catch (e) {
        if (alive) error = friendlyBackendError(e);
      }
    }
  });

  onDestroy(() => {
    alive = false;
    clearSecrets();
  });

  async function suggestPhrase() {
    if (busy) return;
    error = '';
    message = '';
    try {
      const phrase = await GenerateMasterPasswordHint(selectedTheme);
      if (!alive) return;
      hintText = phrase || '';
      confirmFinal = false;
      message = 'Предложена нейтральная фраза (сгенерирована локально без доступа к мастер-паролю). Вы можете изменить её перед подтверждением.';
    } catch (e) {
      if (alive) error = friendlyBackendError(e);
    }
  }

  async function copyMemo() {
    if (!trimmedHint) return;
    try {
      await navigator.clipboard.writeText(trimmedHint);
      message = 'Мнемоника скопирована для личной памятки. На экране входа она не сохраняется.';
    } catch {
      message = 'Запишите или перепишите фразу вручную в личную памятку.';
    }
  }

  async function submit() {
    if (busy) return;
    error = '';
    message = '';

    if (!trimmedHint) {
      error = 'Введите текст подсказки или нажмите «Предложить фразу».';
      return;
    }
    if (runeCount > MAX_HINT_RUNES) {
      error = `Подсказка не должна превышать ${MAX_HINT_RUNES} символов.`;
      return;
    }
    if (!confirmFinal) {
      error = 'Подтвердите окончательный текст подсказки.';
      return;
    }
    if (storageMode === 'login-visible' && !confirmLoginExposure) {
      error = 'Подтвердите, что понимаете: подсказку на экране входа увидит любой пользователь этого компьютера.';
      return;
    }

    if (mode === 'setup') {
      dispatch('apply', {
        action: storageMode === 'login-visible' ? 'set' : 'separate',
        text: trimmedHint,
      });
      return;
    }

    if (!password) {
      error = 'Введите текущий мастер-пароль для подтверждения.';
      return;
    }
    if (totpEnabled && !/^\d{6}$/.test(totpCode)) {
      error = 'Введите шестизначный код TOTP.';
      return;
    }

    busy = true;
    const pw = password;
    const code = totpCode;
    clearSecrets();
    try {
      const showOnLogin = storageMode === 'login-visible';
      const nextStatus = await SetMasterPasswordHint(pw, code, trimmedHint, showOnLogin);
      if (!alive) return;
      currentStatus = nextStatus;
      confirmFinal = false;
      confirmLoginExposure = false;
      dispatch('saved', {
        status: nextStatus,
        summary: showOnLogin
          ? 'Нейтральная подсказка сохранена для этого профиля и будет видна на экране входа.'
          : 'Выбран режим отдельной личной памятки. Подсказка с экрана входа удалена.',
      });
    } catch (e) {
      if (alive) error = friendlyBackendError(e);
    } finally {
      if (alive) {
        busy = false;
        clearSecrets();
      }
    }
  }

  async function removeHint() {
    if (busy || mode !== 'settings') return;
    error = '';
    message = '';
    if (!password) {
      error = 'Введите текущий мастер-пароль, чтобы удалить подсказку.';
      return;
    }
    if (totpEnabled && !/^\d{6}$/.test(totpCode)) {
      error = 'Введите шестизначный код TOTP.';
      return;
    }
    busy = true;
    const pw = password;
    const code = totpCode;
    clearSecrets();
    try {
      await DeleteMasterPasswordHint(pw, code);
      if (!alive) return;
      currentStatus = { configured: false, mode: 'none', text: '' };
      hintText = '';
      storageMode = 'separate';
      confirmFinal = false;
      confirmLoginExposure = false;
      dispatch('deleted', 'Подсказка к мастер-паролю удалена. Экран входа возвращён в обычный вид.');
    } catch (e) {
      if (alive) error = friendlyBackendError(e);
    } finally {
      if (alive) {
        busy = false;
        clearSecrets();
      }
    }
  }
</script>

<Modal title="Настроить подсказку к мастер-паролю" {busy} on:close>
  <p class="dialog-message">
    Подберите нейтральную фразу или образ, который поможет вспомнить пароль на экране входа.
    Генерация работает локально и не использует мастер-пароль или его параметры.
    Не включайте в текст слова, первые/последние символы, цифры или фрагменты пароля.
  </p>

  {#if mode === 'settings' && currentStatus.configured}
    <div class="hint-current-box" role="status">
      <strong>Текущая подсказка на экране входа (для этого профиля):</strong>
      <p class="hint-preview-text">{currentStatus.text}</p>
    </div>
  {/if}

  <form id="master-hint-form" on:submit|preventDefault={submit}>
    <div class="hint-generator-row">
      <label class="migration-label">Тема мнемоники
        <select bind:value={selectedTheme} disabled={busy}>
          {#each themes as item}
            <option value={item.id}>{item.label}</option>
          {/each}
        </select>
      </label>
      <button type="button" class="secondary-button" disabled={busy} on:click={suggestPhrase}>Предложить фразу</button>
    </div>

    <label class="migration-label">Текст подсказки (обычный текст, до {MAX_HINT_RUNES} символов)
      <textarea
        rows="2"
        maxlength={MAX_HINT_RUNES}
        bind:value={hintText}
        on:input={() => { confirmFinal = false; error = ''; }}
        placeholder="Например: Сосновый берег после утреннего дождя"
        autocomplete="off"
        disabled={busy}
      ></textarea>
    </label>
    <p class="muted hint-counter">{runeCount} / {MAX_HINT_RUNES} символов · отображается без HTML-разметки</p>

    <fieldset class="hint-mode-group" disabled={busy}>
      <legend>Как хранить подсказку?</legend>
      <label class="check-row">
        <input type="radio" name="hint-storage-mode" value="separate" bind:group={storageMode} on:change={() => { confirmLoginExposure = false; error = ''; }} />
        <span><strong>Сохранить мнемонику отдельно, как личную памятку</strong> — программа не записывает текст на диск и не показывает его на экране входа.</span>
      </label>
      <label class="check-row">
        <input type="radio" name="hint-storage-mode" value="login-visible" bind:group={storageMode} on:change={() => { error = ''; }} />
        <span><strong>Показывать нейтральную подсказку на экране входа</strong> — привязывается к текущему профилю хранилища и видна, когда пароль забыт.</span>
      </label>
    </fieldset>

    {#if storageMode === 'separate' && trimmedHint}
      <div class="hint-memo-actions">
        <button type="button" class="secondary-button" disabled={busy} on:click={copyMemo}>Скопировать фразу для личной памятки</button>
      </div>
    {/if}

    {#if storageMode === 'login-visible'}
      <div class="hint-exposure-warning" role="note">
        <p class="warning-text"><strong>Внимание:</strong> эту подсказку увидит любой человек, который откроет окно входа PasswordSaver на этом компьютере. Используйте только нейтральный образ без фрагментов пароля.</p>
        <label class="check-row">
          <input type="checkbox" bind:checked={confirmLoginExposure} disabled={busy} />
          <span>Понимаю, что подсказку увидит любой, кто откроет окно входа на этом компьютере</span>
        </label>
      </div>
    {/if}

    <label class="check-row">
      <input type="checkbox" bind:checked={confirmFinal} disabled={busy} />
      <span>Подтверждаю окончательный текст подсказки</span>
    </label>

    {#if mode === 'settings'}
      <label class="migration-label">Текущий мастер-пароль
        <input type="password" bind:value={password} autocomplete="current-password" disabled={busy} />
      </label>
      {#if totpEnabled}
        <label class="migration-label">Код TOTP
          <input type="text" inputmode="numeric" maxlength="6" bind:value={totpCode} autocomplete="one-time-code" disabled={busy} />
        </label>
      {/if}
    {/if}
  </form>

  {#if error}<p class="error" role="alert">{error}</p>{/if}
  {#if message}<p role="status">{message}</p>{/if}

  <footer class="dialog-buttons">
    <button type="button" class="secondary-button" disabled={busy} on:click={() => dispatch('close')}>Отмена</button>
    {#if mode === 'settings' && currentStatus.configured}
      <button type="button" class="secondary-button" disabled={busy || !password} on:click={removeHint}>Удалить подсказку</button>
    {/if}
    <button type="submit" form="master-hint-form" class="primary-button"
      disabled={busy || !trimmedHint || !confirmFinal || (storageMode === 'login-visible' && !confirmLoginExposure) || (mode === 'settings' && !password)}>
      {mode === 'setup'
        ? (storageMode === 'login-visible' ? 'Применить для нового хранилища' : 'Подтвердить личную памятку')
        : (storageMode === 'login-visible' ? 'Сохранить подсказку' : 'Сохранить режим личной памятки')}
    </button>
  </footer>
</Modal>

<style>
  .hint-generator-row { display: grid; grid-template-columns: 1fr auto; gap: 10px; align-items: end; margin-bottom: 10px; }
  .hint-counter { margin: 4px 0 12px; font-size: 0.85rem; }
  .hint-mode-group { border: 1px solid var(--border); border-radius: 8px; padding: 12px; display: grid; gap: 10px; margin: 10px 0; }
  .hint-current-box, .hint-exposure-warning { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin: 10px 0; display: grid; gap: 6px; }
  .hint-preview-text { margin: 0; font-weight: 500; overflow-wrap: anywhere; }
  .hint-memo-actions { margin: 8px 0; }
  .check-row { display: flex; align-items: flex-start; gap: 8px; margin: 6px 0; }
  .check-row input { width: auto; margin-top: 3px; }
  textarea { width: 100%; font: inherit; padding: 8px 10px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface); color: inherit; resize: vertical; }
</style>
