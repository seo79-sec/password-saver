<script>
  import { onMount } from 'svelte';
  import { Quit, WindowIsMaximised, WindowMinimise, WindowToggleMaximise } from '../../wailsjs/runtime/runtime.js';
  import { HandleWindowMinimise } from '../../wailsjs/go/main/App.js';

  let maximised = false;
  async function refresh() { maximised = await WindowIsMaximised(); }
  function handleMinimise() {
    if (window.go?.main?.App?.HandleWindowMinimise) {
      HandleWindowMinimise().catch(() => WindowMinimise());
    } else {
      WindowMinimise();
    }
  }
  onMount(() => { refresh(); });
  $: sizeLabel = maximised ? 'Восстановить' : 'Развернуть';
</script>

<svelte:window on:resize={refresh}/>
<header class="window-bar" aria-label="Управление окном">
  <div class="caption" on:dblclick={WindowToggleMaximise}>
    <span class="caption-badge" aria-hidden="true">
      <svg viewBox="0 0 24 24"><path d="M7 10V7a5 5 0 0 1 10 0v3M6 10h12v10H6zM12 14v3"/></svg>
    </span>
    <span>PasswordSaver</span>
  </div>
  <button type="button" aria-label="Свернуть" title="Свернуть" on:click={handleMinimise}>
    <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M2 8.5h12"/></svg>
  </button>
  <button type="button" aria-label={sizeLabel} title={sizeLabel} on:click={WindowToggleMaximise}>
    <svg viewBox="0 0 16 16" aria-hidden="true">
      {#if maximised}<path d="M5 4V2.5h8.5V11H12M2.5 5.5h8v8h-8z"/>
      {:else}<rect x="2.5" y="2.5" width="11" height="11"/>{/if}
    </svg>
  </button>
  <button type="button" class="close" aria-label="Закрыть PasswordSaver" title="Закрыть PasswordSaver" on:click={Quit}>
    <svg viewBox="0 0 16 16" aria-hidden="true"><path d="m3 3 10 10M13 3 3 13"/></svg>
  </button>
</header>

<style>
  .window-bar { position:sticky; top:0; z-index:210; height:var(--caption-height); display:flex; background:var(--sidebar); color:var(--text); border-bottom:1px solid var(--border); user-select:none; }
  .caption { flex:1; display:flex; align-items:center; gap:8px; padding-left:12px; font-size:12.5px; font-weight:600; --wails-draggable:drag; }
  .caption-badge { display:inline-flex; align-items:center; justify-content:center; width:19px; height:19px; border-radius:5px; background:linear-gradient(135deg,#1d7ce8,#17a69c); color:#fff; flex-shrink:0; }
  .caption-badge svg { width:12px; height:12px; stroke:#fff; stroke-width:2.1; fill:none; stroke-linecap:round; stroke-linejoin:round; }
  button { width:44px; border:0; background:transparent; display:grid; place-items:center; --wails-draggable:no-drag; }
  button:hover { background:var(--active); }
  button.close:hover { background:var(--danger-bg); color:var(--danger); }
  button:focus-visible { outline-offset:-4px; }
  svg { width:13px; height:13px; stroke:currentColor; fill:none; }
</style>
