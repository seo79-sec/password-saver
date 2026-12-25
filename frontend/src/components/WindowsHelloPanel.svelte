<script>
  import { createEventDispatcher, onMount, onDestroy } from 'svelte';
  import Modal from './Modal.svelte';
  import { GetWindowsHelloStatus, BeginWindowsHello, VerifyWindowsHello, CommitWindowsHello, CancelWindowsHello, DisableWindowsHello } from '../../wailsjs/go/main/App.js';

  export let hasHint = false;
  export let totpEnabled = false;
  const dispatch = createEventDispatcher();
  let status, dialog, pending, message = '', error = '', password = '', code = '';
  let alive = true, loading = false, committing = false;

  async function refresh() {
    loading = true;
    try { const next = await GetWindowsHelloStatus(); if (alive) status = next; }
    catch { if (alive) status = { message: 'Не удалось проверить доступность Windows Hello.' }; }
    finally { if (alive) loading = false; }
  }
  onMount(() => { refresh(); });
  onDestroy(() => { alive = false; close(); });

  function close() {
    const request = pending;
    pending = null;
    if (request?.token) CancelWindowsHello(request.token).catch(() => {});
    dialog = null;
    password = ''; code = ''; error = '';
  }
  function open(action) {
    close();
    message = '';
    dialog = action;
  }
  async function confirm() {
    if (pending) return;
    const request = { token: '' };
    const action = dialog;
    pending = request;
    error = '';
    try {
      const start = BeginWindowsHello(action, password, code);
      password = ''; code = '';
      request.token = await start;
      if (pending !== request) { await CancelWindowsHello(request.token); return; }
      await VerifyWindowsHello(request.token);
      if (pending !== request) return;
      committing = true;
      await CommitWindowsHello(request.token);
      if (pending !== request) return;
      pending = null;
      close();
      message = action === 'enable' ? 'Подтверждение через Windows Hello включено.' : 'Подсказка удалена с экрана входа.';
      if (action === 'delete-hint') dispatch('changed');
      await refresh();
    } catch (e) {
      if (pending === request) error = String(e?.message || e);
    } finally {
      if (request.token) CancelWindowsHello(request.token).catch(() => {});
      if (pending === request) pending = null;
      committing = false;
    }
  }
  async function disable() {
    loading = true;
    try { await DisableWindowsHello(); if (alive) { message = 'Подтверждение через Windows Hello отключено.'; await refresh(); } }
    catch (e) { if (alive) message = String(e?.message || e); }
    finally { if (alive) loading = false; }
  }
</script>

<section class="panel security-section">
  <h2>Windows Hello</h2>
  <p role="status">{status?.message || 'Проверяем доступность Windows Hello…'}</p>
  <p class="muted">Этот переключатель используется только для подтверждения действий внутри уже открытого хранилища (например, удаления подсказки) и не восстанавливает забытый мастер-пароль. Для аварийного восстановления через Windows Hello (WebAuthn PRF) перейдите в «Настройки → Ключ восстановления».</p>
  {#if status?.enabled}<p>Подтверждение удаления подсказки включено для этого профиля на этом ПК.</p>{/if}
  <div class="button-row">
    {#if status?.enabled}
      {#if hasHint}<button class="secondary-button" disabled={loading || !status.available} on:click={() => open('delete-hint')}>Удалить подсказку через Windows Hello</button>{/if}
      <button class="secondary-button" disabled={loading} on:click={disable}>Отключить Windows Hello</button>
    {:else}
      <button class="secondary-button" disabled={loading || !status?.available} on:click={() => open('enable')}>Включить Windows Hello</button>
    {/if}
    {#if status && !status.available}<button class="secondary-button" disabled={loading} on:click={refresh}>Проверить снова</button>{/if}
    {#if hasHint}<button class="secondary-button" on:click={() => dispatch('masterHint')}>Подтвердить удаление мастер-паролем</button>{/if}
  </div>
  {#if message}<p role="status">{message}</p>{/if}
</section>

{#if dialog}
  <Modal title={dialog === 'enable' ? 'Включить Windows Hello' : 'Удалить подсказку с экрана входа'} busy={committing} on:close={close}>
    <p>{dialog === 'enable' ? 'Разрешите Windows Hello подтверждать удаление подсказки в открытом хранилище.' : 'После подтверждения подсказка исчезнет с экрана входа этого профиля.'}</p>
    <form on:submit|preventDefault={confirm}>
      {#if dialog === 'enable'}<label>Текущий мастер-пароль<input type="password" autocomplete="current-password" bind:value={password} disabled={!!pending} required /></label>{/if}
      {#if totpEnabled}<label>Код TOTP<input inputmode="numeric" autocomplete="one-time-code" pattern={"[0-9]{6}"} maxlength="6" bind:value={code} disabled={!!pending} required /></label>{/if}
      {#if error}<p class="error" role="alert">{error}</p>{/if}
      {#if pending}<p role="status">Ожидаем подтверждения Windows…</p>{/if}
      <footer class="dialog-buttons">
        <button type="button" class="secondary-button" disabled={committing} on:click={close}>Отмена</button>
        <button class="primary-button" disabled={!!pending}>Подтвердить через Windows Hello</button>
      </footer>
    </form>
  </Modal>
{/if}
