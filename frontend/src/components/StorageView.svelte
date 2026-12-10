<script>
  import { createEventDispatcher } from 'svelte';
  import Icon from './Icon.svelte';
  export let storage;
  export let vault;
  export let exportBusy = false;
  export let workspaceActive = false;
  const dispatch = createEventDispatcher();
</script>

<header class="page-heading">
  <div>
    <h1>Хранилища</h1>
    <p>Импорт, перенос паролей и резервные копии</p>
  </div>
</header>

{#if vault?.state === 'v2-active'}
  <section class="panel transfer-hub" aria-label="Перенос и импорт паролей">
    <div class="section-heading">
      <span class="brand-mark"><Icon name="layers"/></span>
      <div>
        <h2>Как перенести пароли</h2>
        <p class="muted">Выберите, откуда хотите загрузить записи или куда сохранить копию</p>
      </div>
    </div>

    <div class="transfer-grid">
      <article class="transfer-card">
        <div class="transfer-card-head">
          <span class="transfer-icon"><Icon name="globe" size={20}/></span>
          <div>
            <h3>Из браузера или другого менеджера</h3>
            <p class="muted">Chrome, Edge, Firefox, Bitwarden, KeePass</p>
          </div>
        </div>
        <ol class="transfer-steps">
          <li>Экспортируйте пароли в файл <code>.csv</code> в вашем браузере.</li>
          <li>Выберите файл — программа покажет список и дубликаты.</li>
          <li>Отметьте нужные записи и подтвердите импорт.</li>
        </ol>
        <div class="transfer-card-foot">
          <button class="primary-button" disabled={exportBusy} on:click={() => dispatch('csvImport')}>
            Импорт из браузера (CSV)
          </button>
        </div>
      </article>

      <article class="transfer-card">
        <div class="transfer-card-head">
          <span class="transfer-icon"><Icon name="key" size={20}/></span>
          <div>
            <h3>Из файла PasswordSaver (.enc)</h3>
            <p class="muted">Перенос с другого ПК или из резервной копии</p>
          </div>
        </div>
        <ol class="transfer-steps">
          <li>Выберите файл копии <code>.enc</code> с флешки или диска.</li>
          <li>Введите мастер-пароль, которым копия была защищена.</li>
          <li>Выберите нужные записи — существующие пароли не удалятся.</li>
        </ol>
        <div class="transfer-card-foot">
          <button class="primary-button" disabled={exportBusy} on:click={() => dispatch('checkCopy', true)}>
            Импортировать записи из копии
          </button>
        </div>
      </article>

      <article class="transfer-card">
        <div class="transfer-card-head">
          <span class="transfer-icon"><Icon name="database" size={20}/></span>
          <div>
            <h3>Резервная копия для переноса</h3>
            <p class="muted">Сохранить или проверить зашифрованный файл</p>
          </div>
        </div>
        <p class="muted transfer-desc">
          {#if workspaceActive}
            Зашифрованный экспорт рабочей копии v3 доступен на вкладке «Устройства». Здесь можно проверить любой файл копии без записи в хранилище.
          {:else}
            Сохраните зашифрованный файл <code>.enc</code> на флешку — на другом ПК его можно загрузить через «Импортировать записи из копии» или восстановить на экране входа.
          {/if}
        </p>
        <div class="transfer-card-foot button-row">
          {#if !workspaceActive}
            <button class="secondary-button" disabled={exportBusy} on:click={() => dispatch('export')}>
              {exportBusy ? 'Сохранение копии…' : 'Экспортировать зашифрованную копию'}
            </button>
          {/if}
          <button class="secondary-button" disabled={exportBusy} on:click={() => dispatch('checkCopy', false)}>
            Проверить целостность копии
          </button>
        </div>
      </article>
    </div>
  </section>
{/if}

<section class="panel storage-panel">
  <div class="section-heading">
    <span class="brand-mark"><Icon name="lock"/></span>
    <div>
      <h2>Основное</h2>
      <p class="muted">{workspaceActive ? 'Рабочая копия v3 (синхронизация устройств)' : 'Локальное хранилище на этом компьютере'}</p>
    </div>
    <span class="state-chip positive">Разблокировано</span>
  </div>
  <dl class="storage-details">
    <div><dt>Папка профиля</dt><dd><code>{storage?.path || 'Не удалось определить'}</code></dd></div>
    <div><dt>Формат</dt><dd>{storage?.format || 'Не определён'}</dd></div>
    <div><dt>Алгоритм</dt><dd>{storage?.algorithm || 'Не определён'}</dd></div>
    <div><dt>Резервная копия</dt><dd>{storage?.backupPresent ? 'Имеется на устройстве (.bak)' : 'Не найдена'}</dd></div>
    <div><dt>Служебные файлы</dt><dd>{storage?.temporaryFiles || 0}</dd></div>
  </dl>
  <div class="button-row">
    <button class="secondary-button" on:click><Icon name="folder" size={18}/>Открыть папку хранилища</button>
  </div>
  <p class="muted storage-note">Восстановление из резервной копии целиком (с заменой текущего файла) доступно на экране входа до разблокировки.</p>
</section>

<section class="panel storage-panel">
  <h2>Формат хранилища</h2>
  {#if workspaceActive}
    <p class="muted">Открыта рабочая копия v3. Новые и импортированные записи сохраняются напрямую в неё. Экспорт отдельной копии v2 выполняется на вкладке «Устройства».</p>
  {:else}
    <p class="muted">{vault?.state === 'v2-active' ? 'Активен современный формат v2. Автоматического отката к v1 не будет.' : vault?.state === 'v1-prepared' ? 'Переход к v2 подготовлен и ожидает вашего решения.' : 'Активен совместимый формат v1.'}</p>
  {/if}
  <slot/>
</section>

<style>
  .transfer-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 14px;
  }
  .transfer-card {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 16px;
    border: 1px solid var(--border);
    border-radius: 14px;
    background: var(--surface-soft);
  }
  .transfer-card-head {
    display: flex;
    align-items: flex-start;
    gap: 10px;
  }
  .transfer-card-head h3 {
    font-size: 14px;
    line-height: 1.35;
    margin: 0 0 3px;
  }
  .transfer-card-head p {
    font-size: 12px;
    line-height: 1.4;
    margin: 0;
  }
  .transfer-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 36px;
    height: 36px;
    border-radius: 10px;
    background: var(--active);
    color: var(--blue);
    flex-shrink: 0;
  }
  .transfer-steps {
    margin: 0;
    padding-left: 18px;
    display: grid;
    gap: 6px;
    font-size: 12px;
    line-height: 1.5;
    color: var(--text);
  }
  .transfer-desc {
    margin: 0;
    font-size: 12px;
    line-height: 1.55;
  }
  .transfer-card-foot {
    margin-top: auto;
    padding-top: 4px;
  }
  .transfer-card-foot button {
    width: 100%;
    white-space: normal;
  }
  .storage-note {
    margin: 12px 0 0;
    font-size: 12px;
  }
  @media (max-width: 1020px) {
    .transfer-grid { grid-template-columns: 1fr; }
  }
</style>
