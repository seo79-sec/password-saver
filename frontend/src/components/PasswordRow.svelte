<script>
  import { createEventDispatcher, onDestroy } from 'svelte';
  import Icon from './Icon.svelte';
  import { accountLabel, displayDomain } from '../ui.js';
  import { GetAccountTOTPCode } from '../../wailsjs/go/main/App.js';

  export let account;
  export let visible = false;
  const dispatch = createEventDispatcher();
  $: label = accountLabel(account);
  $: domain = displayDomain(account.url);

  let totpOpen = false;
  let totpCode = '';
  let totpRemaining = 0;
  let totpTimer = null;
  let alive = true;

  function stopTOTP() {
    if (totpTimer) {
      clearInterval(totpTimer);
      totpTimer = null;
    }
    totpOpen = false;
    totpCode = '';
    totpRemaining = 0;
  }

  async function fetchTOTP() {
    if (!alive || !account?.totpSecret) return;
    try {
      const res = await GetAccountTOTPCode(account.id);
      if (!alive || !totpOpen) return;
      totpCode = res?.code || '';
      totpRemaining = Number(res?.remaining || 30);
    } catch {
      if (alive) stopTOTP();
    }
  }

  async function toggleTOTP() {
    if (totpOpen) {
      stopTOTP();
      return;
    }
    totpOpen = true;
    await fetchTOTP();
    if (!alive || !totpOpen) return;
    totpTimer = setInterval(() => {
      if (!alive || !totpOpen) { stopTOTP(); return; }
      if (totpRemaining <= 1) {
        fetchTOTP();
      } else {
        totpRemaining -= 1;
      }
    }, 1000);
  }

  $: if (!account?.totpSecret && totpOpen) stopTOTP();

  onDestroy(() => {
    alive = false;
    stopTOTP();
  });

  function action(event, name, value) { event.currentTarget.closest('details').open = false; dispatch(name, value); }
</script>
<tr>
  <td>
    <div class="service-cell">
      <span class="service-icon" class:github={label.title.toLowerCase() === 'github'}>
        <Icon name={label.title.toLowerCase() === 'github' ? 'github' : 'globe'} size={27}/>
      </span>
      <div>
        <div class="title-line">
          <strong>{label.title}</strong>
          <button
            type="button"
            class="star-button"
            class:favorited={account.favorite}
            aria-label={account.favorite ? 'Убрать из избранного' : 'Добавить в избранное'}
            aria-pressed={Boolean(account.favorite)}
            title={account.favorite ? 'Убрать из избранного' : 'Добавить в избранное'}
            on:click={() => dispatch('favorite', account)}
          ><Icon name="star" size={15}/></button>
          {#if account.notes}<span class="meta-dot" title="Есть заметка"><Icon name="note" size={13}/></span>{/if}
        </div>
        <small>
          {label.category}{#if domain} · <button type="button" class="inline-url-btn" title={`Скопировать адрес: ${account.url}`} on:click={() => dispatch('copy', account.url)}>{domain}</button>{/if}
        </small>
      </div>
    </div>
  </td>
  <td><button class="login-copy" on:click={() => dispatch('copy', account.login)} title="Скопировать логин"><span>{account.login}</span></button></td>
  <td>
    <div class="password-cell">
      <span class:exposed={visible} class="password-value">{visible ? account.password : '•••••••••••'}</span>
      <button class="icon-button" aria-label={visible ? 'Скрыть пароль' : 'Показать пароль'} aria-pressed={visible} on:click={() => dispatch('toggle', account.id)}><Icon name={visible ? 'eyeOff' : 'eye'} size={19}/></button>
      <button class="icon-button" aria-label="Скопировать пароль" on:click={() => dispatch('copy', account.password)}><Icon name="copy" size={19}/></button>
      {#if account.totpSecret}
        {#if totpOpen && totpCode}
          <button type="button" class="totp-pill" title="Нажмите, чтобы скопировать 2FA-код" on:click={() => dispatch('copy', totpCode)}>
            <code>{totpCode.slice(0, 3)} {totpCode.slice(3)}</code>
            <span>{totpRemaining}с</span>
          </button>
        {/if}
        <button type="button" class="icon-button" aria-label={totpOpen ? 'Скрыть код 2FA' : 'Показать код 2FA'} aria-pressed={totpOpen} title="Код 2FA (TOTP)" on:click={toggleTOTP}><Icon name="qr" size={18}/></button>
      {/if}
    </div>
  </td>
  <td class="row-actions"><details><summary class="icon-button" aria-label="Действия с записью"><Icon name="more"/></summary><div class="row-menu"><button on:click={event => action(event, 'edit', account)}><Icon name="edit" size={17}/>Редактировать</button><button class="danger-text" on:click={event => action(event, 'delete', account.id)}><Icon name="trash" size={17}/>Удалить</button></div></details></td>
</tr>

<style>
  .title-line { display: inline-flex; align-items: center; gap: 6px; }
  .star-button { background: transparent; border: none; padding: 2px; cursor: pointer; color: var(--muted); opacity: 0.55; display: inline-flex; align-items: center; }
  .star-button:hover, .star-button.favorited { opacity: 1; color: #d97706; }
  .meta-dot { color: var(--muted); display: inline-flex; align-items: center; }
  .inline-url-btn { background: transparent; border: none; padding: 0; color: inherit; cursor: pointer; font: inherit; text-decoration: underline dotted; }
  .totp-pill { display: inline-flex; align-items: center; gap: 5px; padding: 3px 8px; border-radius: 999px; border: 1px solid var(--border); background: transparent; color: inherit; cursor: pointer; font-size: 0.84rem; }
  .totp-pill code { font-family: monospace; font-weight: 600; letter-spacing: 0.5px; }
  .totp-pill span { color: var(--muted); font-size: 0.78rem; }
</style>
