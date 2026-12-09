<script>
  import { onMount } from 'svelte';
  import Modal from './Modal.svelte';
  import { GetDevicesStatus, GetWindowsInstallInfo, OpenWindowsInstalledApps } from '../../wailsjs/go/main/App.js';

  export let storage;
  let info;
  let relayDir;
  let error = '';
  let opening = false;

  onMount(() => {
    GetWindowsInstallInfo().then(value => info = value).catch(() => {
      error = 'Не удалось определить папку программы.';
    });
    GetDevicesStatus().then(value => relayDir = value.localRelayDir).catch(() => {});
  });

  async function openSettings() {
    opening = true;
    error = '';
    try {
      await OpenWindowsInstalledApps();
    } catch {
      error = 'Откройте «Параметры Windows» → «Приложения» → «Установленные приложения» и найдите PasswordSaver.';
    } finally {
      opening = false;
    }
  }
</script>

<Modal title="Удалить PasswordSaver" on:close>
  {#if info}
    <p>Папка программы<br><code>{info.directory}</code></p>
    <p>Перед удалением завершите обмен и сохраните изменения, затем закройте PasswordSaver.</p>
    {#if !info.installed}
      <p>Это portable-версия. После закрытия удалите <code>password-saver.exe</code> из указанной папки и созданные для него ярлыки.</p>
    {/if}
    <h3>Пользовательские данные сохраняются</h3>
    <p>Зашифрованные хранилища и локальные резервные копии<br><code>{storage.path || '%LOCALAPPDATA%\\PasswordSaver\\vaults\\default'}</code></p>
    {#each storage.legacyPaths || [] as path}
      <p>Старое расположение<br><code>{path}</code></p>
    {/each}
    <p>Внешние резервные копии и подготовленные экспорты остаются в папках, выбранных при сохранении.</p>
    <p>Данные встроенного LAN-реле находятся в папке хранилища. Данные отдельного частного реле остаются в папке, заданной при его запуске.
      {#if relayDir}<br><code>{relayDir}</code>{/if}
    </p>
    {#if info.installed}
      <p>В списке установленных приложений найдите PasswordSaver и выберите «Удалить».</p>
      <button class="secondary-button" disabled={opening} on:click={openSettings}>Открыть установленные приложения</button>
    {/if}
  {:else if !error}
    <p role="status">Проверяем расположение программы…</p>
  {/if}
  {#if error}<p class="error" role="alert">{error}</p>{/if}
</Modal>
