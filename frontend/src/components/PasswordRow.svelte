<script>
  import { createEventDispatcher, onDestroy } from 'svelte';
  import Icon from './Icon.svelte';
  import ServiceAvatar from './ServiceAvatar.svelte';
  import { accountLabel, displayDomain, estimatePasswordStrength } from '../ui.js';
  import { GetAccountTOTPCode } from '../../wailsjs/go/main/App.js';

  export let account;
  export let visible = false;
  export let revealedPassword = '';
  export let selected = false;
  export let health = null;
  const dispatch = createEventDispatcher();
  $: label = accountLabel(account);
  $: domain = displayDomain(account.url);
  $: hasTOTP = Boolean(account?.hasTOTP || account?.totpSecret);
  $: strength = health?.strength || account?.strength || estimatePasswordStrength(account?.password || '');
  $: strengthHint = [
    `Стойкость: ${strength.label}`,
    health?.reused ? `повторяется (${health.reusedCount})` : '',
    health?.old ? 'старше 180 дней' : '',
  ].filter(Boolean).join(' · ');

  function handleRowClick(event) {
    if (event.target.closest('button, a, summary, details, input')) return;
    dispatch('select', account.id);
  }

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
    if (!alive || !hasTOTP) return;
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

  $: if (!hasTOTP && totpOpen) stopTOTP();

  onDestroy(() => {
    alive = false;
    stopTOTP();
  });

  function action(event, name, value) { event.currentTarget.closest('details').open = false; dispatch(name, value); }
</script>
<tr class:selected on:click={handleRowClick}>
  <td>
    <div class="service-cell">
      <ServiceAvatar {account} size="md"/>
      <div>
        <div class="title-line">
          <button type="button" class="title-select-btn" aria-pressed={selected} on:click={() => dispatch('select', account.id)}>
            <strong>{label.title}</strong>
          </button>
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
      <span class="strength-dot tone-{strength.tone}" class:flagged={health?.reused || health?.old} title={strengthHint} aria-hidden="true"></span>
      <span class:exposed={visible} class="password-value">{visible ? (revealedPassword || '•••••••••••') : '•••••••••••'}</span>
      <button class="icon-button" aria-label={visible ? 'Скрыть пароль' : 'Показать пароль'} aria-pressed={visible} on:click={() => dispatch('toggle', account.id)}><Icon name={visible ? 'eyeOff' : 'eye'} size={19}/></button>
      <button class="icon-button" aria-label="Скопировать пароль" on:click={() => dispatch('copyPassword', account.id)}><Icon name="copy" size={19}/></button>
      {#if hasTOTP}
        {#if totpOpen && totpCode}
          <button type="button" class="totp-pill" title="Нажмите, чтобы скопировать 2FA-код" on:click={() => dispatch('copyTOTP', { id: account.id, code: totpCode })}>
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
  tr { cursor: pointer; transition: background .15s ease; }
  tr:hover { background: var(--surface-soft); }
  tr.selected { background: var(--active); }
  .title-line { display: inline-flex; align-items: center; gap: 6px; }
  .title-select-btn { background: transparent; border: none; padding: 0; margin: 0; text-align: left; color: inherit; cursor: pointer; }
  .title-select-btn:hover strong { color: var(--blue); }
  .star-button { background: transparent; border: none; padding: 2px; cursor: pointer; color: var(--muted); opacity: 0.55; display: inline-flex; align-items: center; }
  .star-button:hover, .star-button.favorited { opacity: 1; color: #d97706; }
  .meta-dot { color: var(--muted); display: inline-flex; align-items: center; }
  .inline-url-btn { background: transparent; border: none; padding: 0; color: inherit; cursor: pointer; font: inherit; text-decoration: underline dotted; }
  .strength-dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; margin-right: 4px; }
  .strength-dot.tone-weak { background: var(--danger); }
  .strength-dot.tone-fair { background: var(--warning); }
  .strength-dot.tone-good { background: var(--blue); }
  .strength-dot.tone-strong { background: var(--success); }
  .strength-dot.flagged { box-shadow: 0 0 0 2px var(--warning-bg), 0 0 0 3px var(--warning); }
  .totp-pill { display: inline-flex; align-items: center; gap: 5px; padding: 3px 8px; border-radius: 999px; border: 1px solid var(--border); background: transparent; color: inherit; cursor: pointer; font-size: 0.84rem; }
  .totp-pill code { font-family: monospace; font-weight: 600; letter-spacing: 0.5px; }
  .totp-pill span { color: var(--muted); font-size: 0.78rem; }
</style>
