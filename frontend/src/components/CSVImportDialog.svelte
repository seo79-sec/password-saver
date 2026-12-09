<script>
  import { createEventDispatcher, onDestroy } from 'svelte';
  import Modal from './Modal.svelte';
  import { friendlyBackendError } from '../security.js';
  import { SelectAndPreviewCSVImport, ConfirmCSVImport, CancelCSVImport } from '../../wailsjs/go/main/App.js';

  const dispatch = createEventDispatcher();
  let preview = null;
  let selected = new Set();
  let busy = false;
  let error = '';
  let alive = true;

  function cancelPreview() {
    if (preview?.token) {
      CancelCSVImport(preview.token).catch(() => {});
    }
    preview = null;
    selected = new Set();
  }

  onDestroy(() => {
    alive = false;
    cancelPreview();
  });

  async function pickFile() {
    if (busy) return;
    busy = true;
    error = '';
    cancelPreview();
    try {
      const result = await SelectAndPreviewCSVImport();
      if (!alive) {
        if (result?.token) CancelCSVImport(result.token).catch(() => {});
        return;
      }
      if (!result?.token) return; // User cancelled picker
      preview = result;
      const next = new Set();
      for (const row of result.records || []) {
        if (!row.duplicate) next.add(row.index);
      }
      selected = next;
    } catch (e) {
      if (alive) error = friendlyBackendError(e);
    } finally {
      if (alive) busy = false;
    }
  }

  function toggleRow(index) {
    const next = new Set(selected);
    if (next.has(index)) next.delete(index);
    else next.add(index);
    selected = next;
  }

  function selectOnlyNew() {
    const next = new Set();
    for (const row of preview?.records || []) {
      if (!row.duplicate && !row.conflict) next.add(row.index);
    }
    selected = next;
  }

  function selectAll() {
    const next = new Set();
    for (const row of preview?.records || []) next.add(row.index);
    selected = next;
  }

  async function confirmImport() {
    if (busy || !preview?.token || selected.size === 0) return;
    busy = true;
    error = '';
    const token = preview.token;
    const indices = [...selected];
    try {
      const count = await ConfirmCSVImport(token, indices);
      if (!alive) return;
      preview = null;
      selected = new Set();
      dispatch('complete', count);
    } catch (e) {
      if (alive) {
        error = friendlyBackendError(e);
        preview = null;
        selected = new Set();
      }
    } finally {
      if (alive) busy = false;
    }
  }
</script>

<Modal title="Импорт паролей из браузера (CSV)" {busy} on:close={() => dispatch('close')}>
  {#if !preview}
    <p>Поддерживаются стандартные CSV-экспорты из <strong>Chrome, Edge, Firefox, Bitwarden и KeePass</strong>. Пароли разбираются локально в Go и не покидают компьютер.</p>
    <p class="warning-text">После завершения импорта удалите открытый CSV-файл с диска, так как браузеры сохраняют его в незашифрованном виде.</p>
    {#if error}<p class="error" role="alert">{error}</p>{/if}
    <div class="dialog-buttons">
      <button class="secondary-button" disabled={busy} on:click={() => dispatch('close')}>Отмена</button>
      <button class="primary-button" disabled={busy} on:click={pickFile}>{busy ? 'Чтение файла…' : 'Выбрать CSV-файл'}</button>
    </div>
  {:else}
    <div class="csv-summary">
      <p><strong>Файл:</strong> {preview.fileName} · <strong>Формат:</strong> {preview.detectedFormat}</p>
      <p class="muted">
        Найдено записей: {preview.totalRows} · Дубликатов: {preview.duplicateCount} · Конфликтов пароля: {preview.conflictCount}{#if preview.skippedRows > 0} · Пропущено строк: {preview.skippedRows}{/if}
      </p>
      <div class="button-row">
        <button type="button" class="secondary-button csv-mini" disabled={busy} on:click={selectOnlyNew}>Только новые</button>
        <button type="button" class="secondary-button csv-mini" disabled={busy} on:click={selectAll}>Выбрать все</button>
        <button type="button" class="secondary-button csv-mini" disabled={busy} on:click={() => selected = new Set()}>Снять выбор</button>
      </div>
    </div>
    <div class="csv-list" role="list" aria-label="Предпросмотр записей CSV">
      {#each preview.records as row}
        <label class="csv-row" role="listitem">
          <input type="checkbox" checked={selected.has(row.index)} on:change={() => toggleRow(row.index)} disabled={busy} />
          <span class="csv-row-info">
            <strong>{row.title}</strong>
            <small>{row.login} · {row.category}{#if row.url} · {row.url}{/if}</small>
          </span>
          <span class="csv-badges">
            {#if row.hasTOTP}<span class="state-chip">2FA</span>{/if}
            {#if row.duplicate}<span class="state-chip">Дубликат</span>{:else if row.conflict}<span class="state-chip warn-chip">Другой пароль</span>{:else}<span class="state-chip positive">Новая</span>{/if}
          </span>
        </label>
      {/each}
    </div>
    {#if error}<p class="error" role="alert">{error}</p>{/if}
    <div class="dialog-buttons">
      <button class="secondary-button" disabled={busy} on:click={() => dispatch('close')}>Отмена</button>
      <button class="primary-button" disabled={busy || selected.size === 0} on:click={confirmImport}>
        {busy ? 'Импорт…' : `Импортировать выбранные (${selected.size})`}
      </button>
    </div>
  {/if}
</Modal>

<style>
  .csv-summary { display: grid; gap: 6px; margin-bottom: 10px; }
  .csv-summary p { margin: 0; }
  .csv-mini { padding: 4px 10px; font-size: 0.84rem; }
  .csv-list { max-height: 280px; overflow-y: auto; display: grid; gap: 6px; margin-bottom: 10px; border: 1px solid var(--border); border-radius: 8px; padding: 8px; }
  .csv-row { display: grid; grid-template-columns: auto 1fr auto; gap: 8px; align-items: center; padding: 6px; border-radius: 6px; cursor: pointer; }
  .csv-row:hover { background: rgba(127, 127, 127, 0.08); }
  .csv-row input { width: auto; }
  .csv-row-info { display: grid; gap: 2px; min-width: 0; }
  .csv-row-info small { color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .csv-badges { display: flex; gap: 4px; align-items: center; }
  .warn-chip { background: rgba(217, 119, 6, 0.14); color: #b45309; }
</style>
