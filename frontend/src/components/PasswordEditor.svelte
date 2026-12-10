<script>
  import { createEventDispatcher } from 'svelte';
  import Modal from './Modal.svelte';
  import Icon from './Icon.svelte';
  import { CATEGORIES, estimatePasswordStrength } from '../ui.js';
  export let title = '';
  export let login = '';
  export let password = '';
  export let category = 'Общие';
  export let url = '';
  export let notes = '';
  export let favorite = false;
  export let totpSecret = '';
  export let hasExistingTOTP = false;
  export let keepExistingTOTP = false;
  export let passwordHistory = [];
  export let editing = false;
  export let busy = false;
  let visible = false;
  let totpVisible = false;
  let genMode = 'chars';
  let genLength = 16, genNumbers = true, genSymbols = true, genNoAmbiguous = false;
  let phraseWords = 5, phraseSep = '-', phraseNumber = true;
  const dispatch = createEventDispatcher();
  $: strength = estimatePasswordStrength(password);

  function formatHistoryDate(ts) {
    if (!ts) return '—';
    try {
      return new Date(ts * 1000).toLocaleDateString('ru-RU', { day: '2-digit', month: '2-digit', year: 'numeric' });
    } catch {
      return '—';
    }
  }
</script>
<Modal title={editing ? 'Редактировать запись' : 'Добавить пароль'} {busy} on:close>
  <form on:submit|preventDefault={() => dispatch('save')}>
    <label>Название<input bind:value={title} autocomplete="off" required placeholder="Например, GitHub"/></label>
    <label>Логин<input bind:value={login} autocomplete="off" required placeholder="Имя пользователя или email"/></label>
    <label>Пароль
      <span class="input-with-action">
        <input type={visible ? 'text' : 'password'} value={password} on:input={e => password = e.target.value} autocomplete="new-password" required/>
        <button type="button" class="icon-button" aria-label={visible ? 'Скрыть пароль в форме' : 'Показать пароль в форме'} on:click={() => visible = !visible}><Icon name={visible ? 'eyeOff' : 'eye'}/></button>
      </span>
    </label>
    {#if password}
      <div class="strength-meter" aria-label="Стойкость пароля">
        <div class="strength-track"><div class="strength-fill tone-{strength.tone}" style="width: {Math.min(100, strength.score * 25)}%"></div></div>
        <small class="strength-label">Стойкость: <strong>{strength.label}</strong></small>
      </div>
    {/if}
    <div class="editor-row">
      <label>Категория<select bind:value={category}>{#each [...new Set([...CATEGORIES, category])] as value}<option>{value}</option>{/each}</select></label>
      <label class="favorite-toggle"><input type="checkbox" bind:checked={favorite}/><span>В избранное</span></label>
    </div>
    <label>Адрес сайта (URL, необязательно)<input type="text" bind:value={url} maxlength="512" autocomplete="off" placeholder="https://example.com"/></label>
    <label>Код 2FA (секрет TOTP или otpauth://, необязательно)
      {#if editing && hasExistingTOTP && keepExistingTOTP && !totpSecret}
        <div class="totp-existing-row">
          <small class="muted">2FA (TOTP) уже настроен в хранилище (исходный секрет скрыт).</small>
          <button type="button" class="secondary-button history-copy" on:click={() => keepExistingTOTP = false}>Удалить 2FA</button>
        </div>
      {/if}
      <span class="input-with-action">
        <input type={totpVisible ? 'text' : 'password'} value={totpSecret} on:input={e => { totpSecret = e.target.value; if (totpSecret) keepExistingTOTP = false; }} autocomplete="off" spellcheck="false" placeholder={editing && hasExistingTOTP && keepExistingTOTP ? 'Введите новый секрет для замены' : 'Base32 или otpauth://totp/...'}/>
        <button type="button" class="icon-button" aria-label={totpVisible ? 'Скрыть секрет TOTP' : 'Показать секрет TOTP'} on:click={() => totpVisible = !totpVisible}><Icon name={totpVisible ? 'eyeOff' : 'eye'}/></button>
      </span>
    </label>
    <label>Заметки (необязательно)<textarea rows="3" maxlength="4000" bind:value={notes} autocomplete="off" placeholder="Резервные ответы, номер договора или пояснение…"></textarea></label>

    <details class="generator">
      <summary><Icon name="key" size={17}/>Генератор паролей</summary>
      <div class="gen-mode-tabs" role="tablist" aria-label="Тип генератора">
        <button type="button" role="tab" aria-selected={genMode === 'chars'} class:active={genMode === 'chars'} on:click={() => genMode = 'chars'}>Символы</button>
        <button type="button" role="tab" aria-selected={genMode === 'phrase'} class:active={genMode === 'phrase'} on:click={() => genMode = 'phrase'}>Парольная фраза</button>
      </div>
      {#if genMode === 'chars'}
        <label>Длина: {genLength}<input type="range" min="8" max="64" bind:value={genLength}/></label>
        <div class="checkbox-row">
          <label><input type="checkbox" bind:checked={genNumbers}/>Цифры</label>
          <label><input type="checkbox" bind:checked={genSymbols}/>Символы</label>
          <label><input type="checkbox" bind:checked={genNoAmbiguous}/>Без 0/O, 1/l/I</label>
        </div>
        <button type="button" class="secondary-button" on:click={() => dispatch('generate', { length: genLength, numbers: genNumbers, symbols: genSymbols, excludeAmbiguous: genNoAmbiguous })}>Сгенерировать</button>
      {:else}
        <label>Слов: {phraseWords}<input type="range" min="4" max="8" bind:value={phraseWords}/></label>
        <div class="editor-row">
          <label>Разделитель
            <select bind:value={phraseSep}>
              <option value="-">Дефис (-)</option>
              <option value=".">Точка (.)</option>
              <option value="_">Подчёркивание (_)</option>
              <option value=" ">Пробел</option>
            </select>
          </label>
          <label class="favorite-toggle"><input type="checkbox" bind:checked={phraseNumber}/><span>Добавить число</span></label>
        </div>
        <button type="button" class="secondary-button" on:click={() => dispatch('generatePassphrase', { words: phraseWords, separator: phraseSep, includeNumber: phraseNumber })}>Сгенерировать фразу</button>
      {/if}
    </details>

    {#if editing && passwordHistory?.length}
      <details class="history-box">
        <summary><Icon name="clock" size={16}/>История паролей ({passwordHistory.length})</summary>
        <ul class="history-list">
          {#each passwordHistory as item, idx}
            <li>
              <span class="history-date">{formatHistoryDate(item.changedAt)}</span>
              <code class="history-mask">••••••••••</code>
              <button type="button" class="secondary-button history-copy" on:click={() => dispatch('copyHistory', { index: item.index ?? idx })}>Копировать</button>
            </li>
          {/each}
        </ul>
      </details>
    {/if}

    <footer class="dialog-buttons">
      <button type="button" class="secondary-button" disabled={busy} on:click={() => dispatch('close')}>Отмена</button>
      <button class="primary-button" disabled={busy}>{busy ? 'Сохранение…' : 'Сохранить запись'}</button>
    </footer>
  </form>
</Modal>

<style>
  .strength-meter { display: grid; gap: 4px; margin: -4px 0 8px; }
  .strength-track { height: 6px; border-radius: 999px; background: var(--border); overflow: hidden; }
  .strength-fill { height: 100%; border-radius: 999px; transition: width 160ms ease; }
  .tone-weak { background: #dc2626; }
  .tone-fair { background: #d97706; }
  .tone-good { background: #2563eb; }
  .tone-strong { background: #16a34a; }
  .strength-label { color: var(--muted); font-size: 0.84rem; }
  .editor-row { display: grid; grid-template-columns: 1fr auto; gap: 12px; align-items: end; }
  .favorite-toggle { display: flex; flex-direction: row; align-items: center; gap: 8px; padding-bottom: 8px; white-space: nowrap; }
  .favorite-toggle input { width: auto; }
  .gen-mode-tabs { display: flex; gap: 6px; margin: 8px 0; }
  .gen-mode-tabs button { flex: 1; padding: 6px 10px; border-radius: 8px; border: 1px solid var(--border); background: transparent; color: inherit; cursor: pointer; font-size: 0.88rem; }
  .gen-mode-tabs button.active { background: var(--accent, #2563eb); color: #fff; border-color: transparent; }
  .history-box { border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; margin: 8px 0; }
  .history-box summary { display: flex; align-items: center; gap: 6px; cursor: pointer; font-weight: 500; }
  .history-list { list-style: none; padding: 8px 0 0; margin: 0; display: grid; gap: 6px; }
  .history-list li { display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: 0.88rem; }
  .history-date { color: var(--muted); }
  .history-copy { padding: 4px 10px; font-size: 0.82rem; }
  .totp-existing-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin: 2px 0 6px; }
</style>
