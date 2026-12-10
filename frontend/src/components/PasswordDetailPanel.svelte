<script>
  import { createEventDispatcher, onDestroy } from 'svelte';
  import Icon from './Icon.svelte';
  import ServiceAvatar from './ServiceAvatar.svelte';
  import { accountLabel, accountHealthFlags, displayDomain, safeExternalURL, formatUpdatedDate } from '../ui.js';
  import { GetAccountTOTPCode } from '../../wailsjs/go/main/App.js';

  export let account;
  export let visible = false;
  export let revealedPassword = '';

  const dispatch = createEventDispatcher();
  $: label = accountLabel(account);
  $: domain = displayDomain(account?.url);
  $: safeUrl = safeExternalURL(account?.url);
  $: hasTOTP = Boolean(account?.hasTOTP || account?.totpSecret);
  $: health = accountHealthFlags(account);
  $: updatedText = formatUpdatedDate(account?.updatedAt);
  $: history = Array.isArray(account?.passwordHistory) ? account.passwordHistory : [];

  let totpCode = '';
  let totpRemaining = 0;
  let totpTimer = null;
  let totpAccountId = '';
  let alive = true;

  function stopTOTP() {
    if (totpTimer) {
      clearInterval(totpTimer);
      totpTimer = null;
    }
    totpCode = '';
    totpRemaining = 0;
    totpAccountId = '';
  }

  async function refreshTOTP(targetId) {
    if (!alive || !targetId) return;
    try {
      const res = await GetAccountTOTPCode(targetId);
      if (!alive || totpAccountId !== targetId) return;
      totpCode = res?.code || '';
      totpRemaining = Number(res?.remaining || 30);
    } catch {
      if (alive && totpAccountId === targetId) stopTOTP();
    }
  }

  function startTOTP(targetId) {
    stopTOTP();
    totpAccountId = targetId;
    refreshTOTP(targetId);
    totpTimer = setInterval(() => {
      if (!alive || totpAccountId !== targetId) { stopTOTP(); return; }
      if (totpRemaining <= 1) {
        refreshTOTP(targetId);
      } else {
        totpRemaining -= 1;
      }
    }, 1000);
  }

  $: if (account?.id && hasTOTP) {
    if (totpAccountId !== account.id) startTOTP(account.id);
  } else if (totpAccountId) {
    stopTOTP();
  }

  onDestroy(() => {
    alive = false;
    stopTOTP();
  });
</script>

<aside class="detail-panel" aria-label="Детали записи">
  <header class="detail-header">
    <ServiceAvatar {account} size="lg"/>
    <div class="detail-heading">
      <div class="detail-title-row">
        <h2>{label.title}</h2>
        <button
          type="button"
          class="detail-star"
          class:favorited={account.favorite}
          aria-label={account.favorite ? 'Убрать запись из избранного' : 'Добавить запись в избранное'}
          aria-pressed={Boolean(account.favorite)}
          on:click={() => dispatch('favorite', account)}
        ><Icon name="star" size={16}/></button>
      </div>
      <div class="detail-badges">
        <span class="detail-chip">{label.category}</span>
        {#if domain}<span class="detail-chip muted-chip">{domain}</span>{/if}
      </div>
    </div>
    <button type="button" class="icon-button detail-close" aria-label="Закрыть карточку записи" on:click={() => dispatch('close')}>
      <Icon name="close" size={18}/>
    </button>
  </header>

  <div class="detail-actions">
    <button type="button" class="secondary-button" on:click={() => dispatch('edit', account)}>
      <Icon name="edit" size={16}/>Редактировать
    </button>
    <button type="button" class="secondary-button danger-text" on:click={() => dispatch('delete', account.id)}>
      <Icon name="trash" size={16}/>Удалить
    </button>
  </div>

  <div class="detail-fields">
    <div class="detail-field">
      <span class="detail-label">Логин</span>
      <div class="detail-value-row">
        <span class="detail-value">{account.login}</span>
        <button type="button" class="icon-button" aria-label="Скопировать логин из карточки" title="Скопировать логин" on:click={() => dispatch('copy', account.login)}>
          <Icon name="copy" size={17}/>
        </button>
      </div>
    </div>

    <div class="detail-field">
      <div class="detail-label-row">
        <span class="detail-label">Пароль</span>
        <span class="strength-badge tone-{health.strength.tone}">
          {health.strength.label}
        </span>
      </div>
      <div class="detail-value-row">
        <span class="detail-value mono" class:exposed={visible}>{visible ? (revealedPassword || '••••••••••••') : '••••••••••••'}</span>
        <button type="button" class="icon-button" aria-label={visible ? 'Скрыть пароль в карточке' : 'Показать пароль в карточке'} aria-pressed={visible} on:click={() => dispatch('toggle', account.id)}>
          <Icon name={visible ? 'eyeOff' : 'eye'} size={17}/>
        </button>
        <button type="button" class="icon-button" aria-label="Скопировать пароль из карточки" title="Скопировать пароль" on:click={() => dispatch('copyPassword', account.id)}>
          <Icon name="copy" size={17}/>
        </button>
      </div>
      <div class="strength-segments" aria-hidden="true">
        {#each [1, 2, 3, 4] as step}
          <span class="strength-seg" class:filled={health.strength.score >= step} data-tone={health.strength.tone}></span>
        {/each}
      </div>
      {#if health.reused || health.old}
        <div class="detail-warnings">
          {#if health.reused}
            <span class="risk-pill warning"><Icon name="warning" size={13}/>Повторяется в {health.reusedCount} записях</span>
          {/if}
          {#if health.old}
            <span class="risk-pill warning"><Icon name="clock" size={13}/>Не обновлялся &gt; 180 дней</span>
          {/if}
        </div>
      {/if}
    </div>

    {#if hasTOTP}
      <div class="detail-field totp-card">
        <div class="detail-label-row">
          <span class="detail-label">Одноразовый код 2FA (TOTP)</span>
          <span class="totp-timer-text">{totpRemaining || 30}с</span>
        </div>
        <div class="detail-value-row">
          <code class="totp-big-code">{totpCode ? `${totpCode.slice(0, 3)} ${totpCode.slice(3)}` : '··· ···'}</code>
          {#if totpCode}
            <button type="button" class="icon-button" aria-label="Скопировать 2FA-код из карточки" title="Скопировать код 2FA" on:click={() => dispatch('copyTOTP', { id: account.id, code: totpCode })}>
              <Icon name="copy" size={17}/>
            </button>
          {/if}
        </div>
        <div class="totp-progress" aria-hidden="true">
          <span class="totp-progress-fill" style={`width:${Math.max(4, Math.min(100, Math.round(((totpRemaining || 30) / 30) * 100)))}%`}></span>
        </div>
      </div>
    {/if}

    {#if account.url}
      <div class="detail-field">
        <span class="detail-label">Веб-сайт</span>
        <div class="detail-value-row">
          <span class="detail-value url-value" title={safeUrl || account.url}>{safeUrl || account.url}</span>
          <button type="button" class="icon-button" aria-label="Скопировать адрес сайта из карточки" title="Скопировать URL" on:click={() => dispatch('copy', account.url)}>
            <Icon name="copy" size={17}/>
          </button>
        </div>
      </div>
    {/if}

    {#if account.notes}
      <div class="detail-field">
        <div class="detail-label-row">
          <span class="detail-label">Заметки</span>
          <button type="button" class="icon-button" aria-label="Скопировать заметку из карточки" title="Скопировать заметку" on:click={() => dispatch('copy', account.notes)}>
            <Icon name="copy" size={16}/>
          </button>
        </div>
        <p class="detail-notes">{account.notes}</p>
      </div>
    {/if}

    {#if history.length}
      <details class="detail-history">
        <summary>История паролей ({history.length})</summary>
        <ul>
          {#each history as item, idx}
            <li>
              <div>
                <code class="history-mask">••••••••</code>
                <small>{formatUpdatedDate(item.changedAt)}</small>
              </div>
              <button type="button" class="icon-button" aria-label="Скопировать предыдущий пароль" title="Скопировать старый пароль" on:click={() => dispatch('copyHistory', { id: account.id, index: item.index ?? idx })}>
                <Icon name="copy" size={15}/>
              </button>
            </li>
          {/each}
        </ul>
      </details>
    {/if}
  </div>

  <footer class="detail-footer">
    <span>Обновлено: {updatedText}</span>
    {#if account.syncVersion}<span>Синхронизация v3</span>{/if}
  </footer>
</aside>

<style>
  .detail-panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 16px;
    box-shadow: var(--shadow);
    padding: 20px;
    display: flex;
    flex-direction: column;
    gap: 16px;
    align-self: start;
    position: sticky;
    top: 20px;
  }
  .detail-header { display: flex; align-items: flex-start; gap: 12px; }
  .detail-heading { flex: 1; min-width: 0; }
  .detail-title-row { display: flex; align-items: center; gap: 6px; }
  .detail-title-row h2 { margin: 0; font-size: 18px; line-height: 1.25; overflow-wrap: anywhere; }
  .detail-star { background: transparent; border: none; padding: 3px; color: var(--muted); opacity: 0.6; display: inline-flex; }
  .detail-star:hover, .detail-star.favorited { opacity: 1; color: #d97706; }
  .detail-close { flex-shrink: 0; margin: -4px -4px 0 0; }
  .detail-badges { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }
  .detail-chip { font-size: 11px; padding: 3px 9px; border-radius: 999px; background: var(--surface-soft); border: 1px solid var(--border); color: var(--text); font-weight: 500; }
  .muted-chip { color: var(--muted); }
  .detail-actions { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
  .detail-actions .secondary-button { min-height: 36px; padding: 7px 12px; font-size: 13px; }
  .detail-fields { display: flex; flex-direction: column; gap: 12px; }
  .detail-field { background: var(--surface-soft); border: 1px solid var(--border); border-radius: 12px; padding: 11px 13px; display: flex; flex-direction: column; gap: 6px; }
  .detail-label-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .detail-label { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
  .detail-value-row { display: flex; align-items: center; gap: 4px; }
  .detail-value { flex: 1; min-width: 0; font-size: 13.5px; overflow-wrap: anywhere; }
  .detail-value.mono { font-family: ui-monospace, 'Cascadia Mono', Consolas, monospace; letter-spacing: 0.04em; }
  .url-value { color: var(--blue); font-size: 12.5px; }
  .strength-badge { font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 999px; }
  .strength-badge.tone-weak { background: var(--danger-bg); color: var(--danger); }
  .strength-badge.tone-fair { background: var(--warning-bg); color: var(--warning); }
  .strength-badge.tone-good { background: var(--active); color: var(--blue); }
  .strength-badge.tone-strong { background: #16a35b18; color: var(--success); }
  .strength-segments { display: grid; grid-template-columns: repeat(4, 1fr); gap: 5px; margin-top: 2px; }
  .strength-seg { height: 4px; border-radius: 999px; background: var(--border); transition: background .2s ease; }
  .strength-seg.filled[data-tone='weak'] { background: var(--danger); }
  .strength-seg.filled[data-tone='fair'] { background: var(--warning); }
  .strength-seg.filled[data-tone='good'] { background: var(--blue); }
  .strength-seg.filled[data-tone='strong'] { background: var(--success); }
  .detail-warnings { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 4px; }
  .risk-pill { display: inline-flex; align-items: center; gap: 5px; font-size: 11px; padding: 3px 8px; border-radius: 8px; }
  .risk-pill.warning { background: var(--warning-bg); color: var(--warning); }
  .totp-big-code { flex: 1; font-family: ui-monospace, 'Cascadia Mono', Consolas, monospace; font-size: 20px; font-weight: 700; letter-spacing: 0.12em; color: var(--blue); }
  .totp-timer-text { font-size: 12px; font-weight: 600; color: var(--muted); font-variant-numeric: tabular-nums; }
  .totp-progress { height: 4px; border-radius: 999px; background: var(--border); overflow: hidden; }
  .totp-progress-fill { display: block; height: 100%; border-radius: 999px; background: var(--blue); transition: width .35s linear; }
  .detail-notes { margin: 0; font-size: 13px; line-height: 1.55; white-space: pre-wrap; overflow-wrap: anywhere; color: var(--text); }
  .detail-history { background: var(--surface-soft); border: 1px solid var(--border); border-radius: 12px; padding: 10px 13px; font-size: 12.5px; }
  .detail-history summary { cursor: pointer; font-weight: 600; color: var(--muted); }
  .detail-history ul { list-style: none; padding: 0; margin: 10px 0 0; display: flex; flex-direction: column; gap: 8px; }
  .detail-history li { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding-top: 6px; border-top: 1px solid var(--border); }
  .detail-history small { display: block; color: var(--muted); font-size: 11px; }
  .history-mask { font-family: monospace; color: var(--muted); }
  .detail-footer { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding-top: 10px; border-top: 1px solid var(--border); font-size: 11.5px; color: var(--muted); }
</style>
