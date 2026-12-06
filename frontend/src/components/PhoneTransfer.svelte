<script>
  import { onMount, onDestroy } from 'svelte';
  import { PhoneTransferAddresses, BeginPhoneTransfer, PhoneTransferStatus, ConfirmPhoneTransfer, CancelPhoneTransfer } from '../../wailsjs/go/main/App.js';
  import { friendlyBackendError } from '../security.js';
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
    try { const values = await PhoneTransferAddresses(); if (alive) { addresses = values; host = values.find(v => v.startsWith('192.168.')) || values[0] || ''; } }
    catch (e) { if (alive) error = friendlyBackendError(e); }
  });
  onDestroy(() => { alive = false; clearInterval(timer); if (invitation) CancelPhoneTransfer(invitation.id).catch(() => {}); invitation = null; status = { candidates: [], approved: '' }; });
  async function begin() {
    if (busy) return;
    busy = true; error = '';
    try {
      const result = await BeginPhoneTransfer(host);
      if (!alive) { CancelPhoneTransfer(result.id).catch(() => {}); return; }
      invitation = result; checked = {};
      timer = setInterval(refresh, 1000);
      await refresh();
    } catch (e) { if (alive) error = friendlyBackendError(e); }
    finally { if (alive) busy = false; }
  }
  async function refresh() {
    if (!invitation || !alive) return;
    try { const next = await PhoneTransferStatus(invitation.id); if (alive) status = next; }
    catch (e) { if (alive) { error = friendlyBackendError(e); clearInterval(timer); } }
  }
  async function approve(fp) {
    if (busy || !checked[fp]) return;
    busy = true; error = '';
    try { await ConfirmPhoneTransfer(invitation.id, fp); if (alive) await refresh(); }
    catch (e) { if (alive) error = friendlyBackendError(e); }
    finally { if (alive) busy = false; }
  }
  async function cancel() {
    if (!invitation) return;
    const id = invitation.id;
    clearInterval(timer); invitation = null; status = { candidates: [], approved: '' }; checked = {};
    try { await CancelPhoneTransfer(id); }
    catch (e) { if (alive) error = friendlyBackendError(e); }
  }
</script>

<section class="panel transfer-panel">
  <span class="edition-badge">ANDROID · ДЕМОНСТРАЦИЯ</span>
  <h2>Передать на телефон</h2>
  <p>Передайте одну зашифрованную копию для чтения. На телефоне пока нет редактирования и двустороннего обмена.</p>
  {#if !invitation}
    <label>Адрес этого компьютера в локальной сети
      <select bind:value={host} disabled={busy}>
        {#each addresses as address}<option value={address}>{address}</option>{/each}
        <option value="127.0.0.1">127.0.0.1 — USB/adb reverse для теста</option>
      </select>
    </label>
    <p class="muted">Телефон и компьютер должны быть в одной сети. При необходимости разрешите этому приложению входящее соединение в частной сети Windows.</p>
    <button class="primary-button" on:click={begin} disabled={busy || !host}>{busy ? 'Подготовка…' : 'Передать на телефон'}</button>
  {:else}
    <p>Откройте сканер в Android-приложении PasswordSaver Transfer Demo. QR содержит только приглашение и данные проверки отправителя.</p>
    <img class="transfer-qr" src={invitation.qr} alt="Одноразовое приглашение для Android" />
    <p>Снимок: {invitation.count} записей. Действует до {new Date(invitation.expires * 1000).toLocaleTimeString()}.</p>
    {#if status.closed}
      <p role="status">Срок приглашения истёк. Закройте его и создайте новое.</p>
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
    <button class="secondary-button" disabled={busy} on:click={cancel}>Закрыть приглашение</button>
    <p class="muted">Закрытие экрана или блокировка Windows прекращает сеанс. Уже полученную копию отозвать этим действием нельзя.</p>
  {/if}
  {#if error}<p class="error" role="alert">{error}</p>{/if}
</section>
<style>
  .transfer-panel { max-width: 760px; }
  .transfer-qr { width: min(100%, 400px); height: auto; display: block; background: white; margin: 20px 0; }
  .fingerprint { display: block; overflow-wrap: anywhere; user-select: text; margin: 12px 0; font-size: 15px; }
  .candidate { border: 1px solid var(--border); padding: 16px; border-radius: 12px; margin: 14px 0; }
  .compare { display: flex; flex-direction: row; align-items: center; gap: 8px; }
  .compare input { width: auto; }
</style>
