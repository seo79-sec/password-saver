<script>
  import { createEventDispatcher } from 'svelte';
  import Modal from './Modal.svelte';
  import Icon from './Icon.svelte';
  import { GenerateMasterPasswordHint } from '../../wailsjs/go/main/App.js';

  export let busy = false;
  export let error = '';
  export let totpEnabled = false;
  export let hasExistingHint = false;

  const dispatch = createEventDispatcher();
  const MAX_HINT_RUNES = 160;
  const fields = [
    { key: 'current', label: 'Текущий мастер-пароль', autocomplete: 'current-password' },
    { key: 'next', label: 'Новый мастер-пароль', autocomplete: 'new-password' },
    { key: 'confirmation', label: 'Повтор нового мастер-пароля', autocomplete: 'new-password' },
  ];
  const themes = [
    { id: 'random', label: 'Случайный нейтральный образ' },
    { id: 'nature', label: 'Природа и пейзаж' },
    { id: 'travel', label: 'Путешествия и места' },
    { id: 'home', label: 'Дом и повседневные вещи' },
    { id: 'books', label: 'Книги, музыка и образы' },
    { id: 'memory', label: 'Личная ассоциация' },
  ];
  let passwords = { current: '', next: '', confirmation: '' };
  let visible = {};
  let totpCode = '';
  let hintAction = 'delete'; // 'delete' | 'separate' | 'set'
  let hintTheme = 'random';
  let hintText = '';
  let confirmHintFinal = false;
  let confirmHintLogin = false;
  let validationError = '';

  async function suggestHint() {
    if (busy) return;
    try {
      const phrase = await GenerateMasterPasswordHint(hintTheme);
      if (phrase) {
        hintText = phrase;
        confirmHintFinal = false;
      }
    } catch { /* Non-fatal if generator unavailable in mock. */ }
  }

  function submit() {
    if (busy) return;
    const trimmedHint = hintText.trim();
    if (!passwords.current) validationError = 'Введите текущий мастер-пароль.';
    else if ([...passwords.next].length < 12) validationError = 'Введите не менее 12 символов для нового пароля.';
    else if (passwords.next === passwords.current) validationError = 'Новый мастер-пароль должен отличаться от текущего.';
    else if (passwords.confirmation !== passwords.next) validationError = 'Новые пароли не совпадают.';
    else if (totpEnabled && !/^\d{6}$/.test(totpCode)) validationError = 'Введите шестизначный код TOTP.';
    else if (hintAction === 'set' && !trimmedHint) validationError = 'Введите новую нейтральную подсказку или выберите удаление прежней.';
    else if (hintAction === 'set' && [...trimmedHint].length > MAX_HINT_RUNES) validationError = `Подсказка не должна превышать ${MAX_HINT_RUNES} символов.`;
    else if (hintAction === 'set' && (!confirmHintFinal || !confirmHintLogin)) validationError = 'Подтвердите окончательный текст новой подсказки и её отображение на экране входа.';
    else {
      validationError = '';
      const request = {
        ...passwords,
        totpCode,
        hintAction,
        hintText: hintAction === 'set' ? trimmedHint : '',
      };
      passwords = { current: '', next: '', confirmation: '' };
      totpCode = '';
      visible = {};
      dispatch('changePassword', request);
    }
  }
</script>

<Modal title="Изменить мастер-пароль" {busy} on:close>
  <p class="dialog-message">Резервная копия будет обновлена до текущего состояния хранилища. После смены войдите с новым паролем. Обычная смена мастер-пароля переупаковывает тот же ключ шифрования данных и не отзывает доступ к ранее скопированным файлам.</p>
  <form on:submit|preventDefault={submit}>
    {#each fields as field}
      <label class="migration-label" for={'master-change-' + field.key}>{field.label}</label>
      <span class="input-with-action">
        <input id={'master-change-' + field.key} type={visible[field.key] ? 'text' : 'password'} autocomplete={field.autocomplete}
          value={passwords[field.key]} on:input={event => passwords[field.key] = event.currentTarget.value} disabled={busy} />
        <button type="button" class="icon-button" disabled={busy} aria-pressed={!!visible[field.key]}
          aria-label={(visible[field.key] ? 'Скрыть: ' : 'Показать: ') + field.label}
          on:click={() => visible[field.key] = !visible[field.key]}>
          <Icon name={visible[field.key] ? 'eyeOff' : 'eye'}/>
        </button>
      </span>
    {/each}
    {#if totpEnabled}
      <label class="migration-label">Код TOTP
        <input type="text" bind:value={totpCode} inputmode="numeric" maxlength="6" autocomplete="one-time-code" disabled={busy} />
      </label>
    {/if}

    <fieldset class="hint-fieldset" disabled={busy}>
      <legend>Подсказка к новому мастер-паролю</legend>
      {#if hasExistingHint}
        <p class="muted">Для прежнего пароля включена подсказка на экране входа. После смены пароля подтвердите новую подсказку либо удалите прежнюю.</p>
      {/if}
      <label class="migration-label">Действие для подсказки
        <select bind:value={hintAction} disabled={busy}>
          <option value="delete">Удалить прежнюю подсказку (не показывать на экране входа)</option>
          <option value="separate">Подобрать новую мнемонику для отдельной памятки (удалить прежнюю с экрана входа)</option>
          <option value="set">Подтвердить новую нейтральную подсказку для экрана входа</option>
        </select>
      </label>

      {#if hintAction === 'separate' || hintAction === 'set'}
        <div class="hint-gen-row">
          <select aria-label="Тема подсказки" bind:value={hintTheme} disabled={busy}>
            {#each themes as t}<option value={t.id}>{t.label}</option>{/each}
          </select>
          <button type="button" class="secondary-button" disabled={busy} on:click={suggestHint}>Предложить фразу</button>
        </div>
        <label class="migration-label">Новая подсказка (обычный текст, до {MAX_HINT_RUNES} символов)
          <input type="text" maxlength={MAX_HINT_RUNES} bind:value={hintText} on:input={() => confirmHintFinal = false} autocomplete="off" disabled={busy} />
        </label>
      {/if}

      {#if hintAction === 'set'}
        <p class="warning-text">Эту подсказку увидит любой, кто откроет окно входа на этом компьютере. Не включайте фрагменты пароля.</p>
        <label class="hint-choice">
          <input type="checkbox" bind:checked={confirmHintFinal} />
          <span>Подтверждаю окончательный текст новой подсказки</span>
        </label>
        <label class="hint-choice">
          <input type="checkbox" bind:checked={confirmHintLogin} />
          <span>Понимаю, что подсказка будет видна на экране входа этого компьютера</span>
        </label>
      {/if}
    </fieldset>

    {#if validationError || error}<p class="error" role="alert">{validationError || error}</p>{/if}
    <footer class="dialog-buttons">
      <button class="secondary-button" type="button" disabled={busy} on:click={() => dispatch('close')}>Отмена</button>
      <button class="primary-button" disabled={busy}>{busy ? 'Смена пароля…' : 'Сменить пароль'}</button>
    </footer>
  </form>
</Modal>

<style>
  .hint-fieldset { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin: 12px 0; display: grid; gap: 8px; }
  .hint-choice { display: flex; align-items: flex-start; gap: 8px; }
  .hint-choice input { width: auto; margin-top: 3px; }
  .hint-gen-row { display: grid; grid-template-columns: 1fr auto; gap: 8px; }
</style>
