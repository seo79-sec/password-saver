<script>
  import { createEventDispatcher, onMount, onDestroy } from 'svelte';
  import { PhoneTransferAddresses, BeginPhoneTransfer, PhoneTransferStatus, ConfirmPhoneTransfer, CancelPhoneTransfer } from '../../wailsjs/go/main/App.js';
  import { friendlyBackendError } from '../security.js';
  export let autoStart = false;
  export let embedded = false;
  const dispatch = createEventDispatcher();
  let addresses = [];
  let host = '';
  let invitation = null;
  let status = { candidates: [], approved: '' };
  let checked = {};
  let busy = false;
  let alive = true;
  let timer;
  let error = '';
  onMount(async () => {
    try {
      const values = await PhoneTransferAddresses();
      if (!alive) return;
      addresses = Array.isArray(values) ? values : [];
      host = addresses.find(v => v.startsWith('192.168.')) || addresses.find(v => v.startsWith('10.')) || addresses[0] || '127.0.0.1';
      if (autoStart && host) {
        await begin();
      }
    } catch (e) {
      if (alive) error = friendlyBackendError(e);
    }
  });
  onDestroy(() => {
    alive = false;
    clearInterval(timer);
    if (invitation) CancelPhoneTransfer(invitation.id).catch(() => {});
    invitation = null;
    status = { candidates: [], approved: '' };
  });
  async function begin() {
    if (busy || !host) return;
    busy = true;
    error = '';
    const previousId = invitation?.id || '';
    clearInterval(timer);
    try {
      const result = await BeginPhoneTransfer(host);
      if (!alive) {
        CancelPhoneTransfer(result.id).catch(() => {});
        return;
      }
      if (previousId && previousId !== result.id) {
        CancelPhoneTransfer(previousId).catch(() => {});
      }
      invitation = result;
      status = { candidates: [], approved: '' };
      checked = {};
      timer = setInterval(refresh, 1000);
      await refresh();
    } catch (e) {
      if (alive) error = friendlyBackendError(e);
    } finally {
      if (alive) busy = false;
    }
  }
  async function refresh() {
    if (!invitation || !alive) return;
    try {
      const next = await PhoneTransferStatus(invitation.id);
      if (alive) status = next;
    } catch (e) {
      if (alive) {
        error = friendlyBackendError(e);
        clearInterval(timer);
      }
    }
  }
  async function approve(fp) {
    if (busy || !checked[fp]) return;
    busy = true;
    error = '';
    try {
      await ConfirmPhoneTransfer(invitation.id, fp);
      if (alive) await refresh();
    } catch (e) {
      if (alive) error = friendlyBackendError(e);
    } finally {
      if (alive) busy = false;
    }
  }
  async function cancel() {
    if (!invitation) {
      if (embedded) dispatch('close');
      return;
    }
    const id = invitation.id;
    clearInterval(timer);
    invitation = null;
    status = { candidates: [], approved: '' };
    checked = {};
    try {
      await CancelPhoneTransfer(id);
    } catch (e) {
      if (alive) error = friendlyBackendError(e);
    }
    if (embedded) dispatch('close');
  }
</script>

<section class:panel={!embedded} class:transfer-panel={!embedded} class:transfer-embedded={embedded}>
  {#if !embedded}
    <span class="edition-badge">ANDROID · ДЕМОНСТРАЦИЯ</span>
    <h2>Передать на телефон</h2>
  {/if}
  <p class="transfer-lead">Передайте одну зашифрованную копию для чтения. На телефоне пока нет редактирования и двустороннего обмена.</p>
  {#if !invitation}
    {#if autoStart && busy && !error}
      <p class="muted" role="status">Подготовка QR-кода для локальной сети…</p>
    {:else}
      <label>Адрес этого компьютера в локальной сети
        <select bind:value={host} disabled={busy}>
          {#each addresses as address}<option value={address}>{address}</option>{/each}
          <option value="127.0.0.1">127.0.0.1 — USB/adb reverse для теста</option>
        </select>
      </label>
      <p class="muted">Телефон и компьютер должны быть в одной сети. При необходимости разрешите этому приложению входящее соединение в частной сети Windows.</p>
      <div class="button-row">
        <button class="primary-button" on:click={begin} disabled={busy || !host}>{busy ? 'Подготовка…' : 'Передать на телефон'}</button>
        {#if embedded}<button class="secondary-button" type="button" on:click={() => dispatch('close')}>Закрыть</button>{/if}
      </div>
    {/if}
  {:else}
    <p>Откройте сканер в Android-приложении PasswordSaver Transfer Demo. QR содержит только приглашение и данные проверки отправителя.</p>
    <div class="transfer-qr-wrap">
      <img class="transfer-qr" src={invitation.qr} alt="Одноразовое приглашение для Android" />
    </div>
    <p class="transfer-meta">Снимок: <strong>{invitation.count}</strong> записей · Действует до <strong>{new Date(invitation.expires * 1000).toLocaleTimeString()}</strong>.</p>
    {#if addresses.length > 0}
      <label class="host-switcher">Адрес компьютера в сети (если телефон не видит ПК, выберите другой интерфейс)
        <div class="host-row">
          <select bind:value={host} disabled={busy}>
            {#each addresses as address}<option value={address}>{address}</option>{/each}
            <option value="127.0.0.1">127.0.0.1 — USB/adb reverse для теста</option>
          </select>
          <button class="secondary-button" type="button" disabled={busy || !host} on:click={begin}>{busy ? 'Обновление…' : 'Обновить QR'}</button>
        </div>
      </label>
    {/if}
    {#if status.closed}
      <p role="status">Срок приглашения истёк. Создайте новое приглашение или закройте окно.</p>
    {:else if status.approved}
      <p role="status">Передача разрешена только выбранному телефону. При обрыве он может повторить получение до истечения приглашения.</p>
      <code class="fingerprint">{status.approved}</code>
    {:else if !status.candidates.length}
      <p role="status">Ожидаем сканирование и запрос телефона…</p>
    {:else}
      <p>Сравните все символы отпечатка на экране телефона и ниже. Подтвердите только свой телефон.</p>
      {#each status.candidates as candidate}
        <div class="candidate">
          <code class="fingerprint">{candidate.fingerprint}</code>
          <label class="compare"><input type="checkbox" bind:checked={checked[candidate.fingerprint]} disabled={busy} />Отпечаток совпадает с моим телефоном</label>
          <button class="primary-button" disabled={busy || !checked[candidate.fingerprint]} on:click={() => approve(candidate.fingerprint)}>Подтвердить этот телефон</button>
        </div>
      {/each}
    {/if}
    <div class="button-row">
      {#if status.closed}
        <button class="primary-button" type="button" disabled={busy || !host} on:click={begin}>Создать новый QR-код</button>
      {/if}
      <button class="secondary-button" disabled={busy} on:click={cancel}>Закрыть приглашение</button>
    </div>
    <p class="muted transfer-note">Закрытие экрана или блокировка Windows прекращает сеанс. Уже полученную копию отозвать этим действием нельзя.</p>
  {/if}
  {#if error}<p class="error" role="alert">{error}</p>{/if}
</section>
<style>
  .transfer-panel { max-width: 760px; }
  .transfer-embedded { display: grid; gap: 10px; }
  .transfer-lead { margin-bottom: 4px; }
  .transfer-qr-wrap { display: flex; justify-content: center; margin: 10px 0 6px; }
  .transfer-qr { width: min(100%, 280px); height: auto; display: block; background: #fff; padding: 12px; border-radius: 14px; box-shadow: 0 4px 18px #040c1a33; }
  .transfer-panel .transfer-qr { width: min(100%, 340px); }
  .transfer-meta { font-size: 13px; margin-bottom: 4px; text-align: center; }
  .host-switcher { margin: 4px 0 6px; }
  .host-row { display: flex; gap: 8px; align-items: center; }
  .host-row select { flex: 1; }
  .transfer-note { margin-top: 8px; margin-bottom: 0; }
  .fingerprint { display: block; overflow-wrap: anywhere; user-select: text; margin: 12px 0; font-size: 14px; }
  .candidate { border: 1px solid var(--border); padding: 14px; border-radius: 12px; margin: 8px 0; background: var(--surface-soft); }
  .compare { display: flex; flex-direction: row; align-items: center; gap: 8px; }
  .compare input { width: auto; }
</style>
