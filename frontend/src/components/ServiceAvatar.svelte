<script>
  import Icon from './Icon.svelte';
  import { serviceAvatar } from '../ui.js';

  export let account = {};
  export let size = 'md';
  $: avatar = serviceAvatar(account);
  $: iconSize = size === 'lg' ? 26 : size === 'sm' ? 18 : 21;
</script>

<span class="service-avatar size-{size} tone-{avatar.tone}" aria-hidden="true">
  {#if avatar.kind === 'icon'}
    <Icon name={avatar.icon} size={iconSize}/>
  {:else}
    <span class="avatar-monogram">{avatar.text}</span>
  {/if}
</span>

<style>
  .service-avatar {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    font-weight: 700;
    letter-spacing: -0.02em;
    border: 1px solid transparent;
    user-select: none;
  }
  .size-sm { width: 32px; height: 32px; border-radius: 9px; font-size: 11px; }
  .size-md { width: 38px; height: 38px; border-radius: 11px; font-size: 13px; }
  .size-lg { width: 48px; height: 48px; border-radius: 14px; font-size: 16px; }
  .avatar-monogram { line-height: 1; }

  .tone-blue { background: var(--avatar-blue-bg); color: var(--avatar-blue-fg); border-color: var(--avatar-blue-bd); }
  .tone-indigo { background: var(--avatar-indigo-bg); color: var(--avatar-indigo-fg); border-color: var(--avatar-indigo-bd); }
  .tone-violet { background: var(--avatar-violet-bg); color: var(--avatar-violet-fg); border-color: var(--avatar-violet-bd); }
  .tone-emerald { background: var(--avatar-emerald-bg); color: var(--avatar-emerald-fg); border-color: var(--avatar-emerald-bd); }
  .tone-teal { background: var(--avatar-teal-bg); color: var(--avatar-teal-fg); border-color: var(--avatar-teal-bd); }
  .tone-amber { background: var(--avatar-amber-bg); color: var(--avatar-amber-fg); border-color: var(--avatar-amber-bd); }
  .tone-rose { background: var(--avatar-rose-bg); color: var(--avatar-rose-fg); border-color: var(--avatar-rose-bd); }
  .tone-slate { background: var(--avatar-slate-bg); color: var(--avatar-slate-fg); border-color: var(--avatar-slate-bd); }
</style>
