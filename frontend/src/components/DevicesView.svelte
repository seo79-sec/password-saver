<script>
 import {onMount,onDestroy,createEventDispatcher} from 'svelte';
 import {GetDevicesStatus,PrepareV3Devices,ConfirmV3Devices,CancelV3DevicesPreparation,OpenV3Devices,BeginV3DeviceRequest,SaveV3DeviceRequest,ReviewV3DeviceRequest,IssueV3DeviceAnswer,AcceptV3DeviceAnswer,ConfigureV3Relay,SetV3ExchangeEnabled,RunV3Exchange,PauseV3Exchange,DisconnectV3Exchange,ResolveV3Conflict,RevokeV3Device,ExportV3AndReturnLocal,ExportV3LocalBackup,UpdateV3RelayAccess,CancelV3DeviceSetup,ReadV3ConflictVersion} from '../../wailsjs/go/main/App.js';
 import {friendlyBackendError} from '../security.js';
 import {ExportV3ReconnectCheckpoint,ImportV3ReconnectCheckpoint} from '../../wailsjs/go/main/App.js';
 import {ReviewV3Reconnect,ApplyV3ReconnectReview,ResumeV3Reconnect} from '../../wailsjs/go/main/App.js';
 const dispatch=createEventDispatcher();
 let state={state:'loading',peers:[],conflicts:[]},error='',message='',busy=false,alive=true;
 let password='',code='',fingerprint='',relay='https://localhost:8443',token='',ca='';
 let inspected=null,showVariantPassword=false;
 let reconnectReview=null;
 let reconnectFlow=null,reconnectApplyChecked=false,reconnectSendChecked=false;
 let preview=null,migrationChecked=false,fingerprintChecked=false,disconnectChecked=false,revokeChecked=false,cancelChecked=false;
 const labels={'local-v2':'Локальное хранилище v2',closed:'Рабочая копия закрыта',owner:'Подключение: владелец',recipient:'Подключение: второе устройство',ready:'Обмен настроен',disconnected:'Обмен отключён','disconnect-pending':'Завершите отключение','removal-pending':'Завершите отзыв','local-v2-copy':'Локальная копия v2'};
 async function refresh(){const next=await GetDevicesStatus();if(alive){if(next.generation!==state.generation||next.sessionID!==state.sessionID){if(inspected)inspected.password='';inspected=null;showVariantPassword=false;reconnectReview=null;if(next.sessionID!==state.sessionID||reconnectFlow?.generation!==next.generation){reconnectFlow=null;reconnectApplyChecked=false;reconnectSendChecked=false;}}state=next;}}
 async function reconnectAction(fn){await action(async()=>{const value=await fn();if(alive&&value?.token){reconnectFlow=value;reconnectApplyChecked=false;reconnectSendChecked=false;return value.stage==='connected'?'Сессия подготовлена. Разрешите обмен и запустите его отдельно.':'';}});}
 async function inspect(record,version){await action(async()=>{const value=await ReadV3ConflictVersion(record,version,state.generation);if(alive){if(inspected)inspected.password='';inspected=value;showVariantPassword=false;}});}
 async function action(fn,done=''){
  if(busy)return;busy=true;error='';message='';
  try{const value=await fn();if(!alive)return;message=done||(typeof value==='string'?value:'');await refresh();if(alive)dispatch('change',state);}
  catch(e){if(alive){error=friendlyBackendError(e);try{await refresh();if(alive)dispatch('change',state);}catch(_){}}}
  finally{password='';code='';token='';if(alive)busy=false;}
 }
 async function pause(){error='';try{await PauseV3Exchange(state.sessionID,!state.paused);await refresh();if(alive)dispatch('change',state);}catch(e){if(alive){error=friendlyBackendError(e);try{await refresh();if(alive)dispatch('change',state);}catch(_){}}}}
 onMount(()=>action(refresh));
 onDestroy(()=>{alive=false;if(inspected)inspected.password='';inspected=null;showVariantPassword=false;password='';code='';token='';fingerprint='';ca='';if(preview)CancelV3DevicesPreparation(preview.token).catch(()=>{});preview=null;});
 async function prepare(){await action(async()=>{const value=await PrepareV3Devices(password,code);if(!alive){await CancelV3DevicesPreparation(value.token);return;}preview=value;migrationChecked=false;});}
 async function confirm(){if(!preview||!migrationChecked)return;await action(async()=>{await ConfirmV3Devices(preview.token,password,code);preview=null;},'Копия v3 проверена и открыта. Исходный v2 сохранён.');}
 async function cancel(){if(preview){const id=preview.token;preview=null;await action(()=>CancelV3DevicesPreparation(id));}}
</script>
<header class="page-heading"><div><h1>Устройства</h1><p>Подключение Windows и ручной обмен</p></div></header>
<section class="panel devices-panel" aria-label="Управление устройствами">
 <div class="state-row"><h2>{labels[state.state]||'Проверка состояния'}</h2><button class="secondary-button" disabled={busy} on:click={()=>action(refresh)}>Обновить состояние</button></div>
 <p>Рабочая копия v3 хранится отдельно от исходного v2 и используется списком паролей. После блокировки откройте её здесь снова; исходник не подставляется автоматически.</p>
 {#if error}<div class="device-error" role="alert">{error}<p>Исправьте указанную причину и повторите действие. «Обновить состояние» перечитывает SQLite без обращения к реле.</p></div>{/if}
 {#if message}<p role="status">{message}</p>{/if}
 {#if !['loading','local-v2-copy'].includes(state.state)}
 <fieldset disabled={busy} class="credentials"><legend>Свежая проверка для переноса, подключения, отзыва и экспорта</legend><label>Мастер-пароль<input type="password" autocomplete="off" bind:value={password}/></label><label>Код TOTP, если включён<input inputmode="numeric" autocomplete="off" maxlength="6" bind:value={code}/></label></fieldset>
 {/if}
 {#if state.state==='closed'}
  <p>Откройте сохранённую копию. Редактирование и экспорт исходника заблокированы.</p>
  <button class="primary-button" disabled={busy||!password} on:click={()=>action(()=>OpenV3Devices(password,code),'Копия открыта. Обмен выключен до отдельного согласия.')}>Открыть рабочую копию</button>
 {:else if state.state==='local-v2'}
  {#if preview}
   <h3>Проверенный перенос</h3><p>Записей: {preview.count}</p><p class="fingerprint">SHA-256 исходника: {preview.sourceSHA256}</p>
   <label class="check"><input type="checkbox" bind:checked={migrationChecked}/>Проверил количество и хочу активировать отдельную копию v3</label><p>Введите пароль и TOTP повторно для активации.</p>
   <div class="button-row"><button class="primary-button" disabled={busy||!migrationChecked||!password} on:click={confirm}>Активировать копию v3</button><button class="secondary-button" disabled={busy} on:click={cancel}>Отменить перенос</button></div>
  {:else}
   <button class="primary-button" disabled={busy||!password} on:click={prepare}>Подготовить перенос в v3</button>
   <h3>Подключиться как второе устройство</h3><p>Нужен пустой профиль и отпечаток с экрана владельца.</p><label>Отпечаток владельца (64 hex)<input autocomplete="off" maxlength="64" bind:value={fingerprint}/></label>
   <button class="secondary-button" disabled={busy||!password||fingerprint.length!==64} on:click={()=>action(()=>BeginV3DeviceRequest(password,code,fingerprint),'Запрос готов. Сохраните файл, передайте владельцу и сверьте отпечатки.')}>Создать подписанный запрос</button>
  {/if}
 {:else if state.state==='owner'||state.state==='recipient'}
  <h3>Сверка подключения</h3><p>Отпечаток владельца:</p><output class="fingerprint">{state.fingerprint}</output>
  {#if state.requestFingerprint}<p>Отпечаток запроса второго устройства:</p><output class="fingerprint">{state.requestFingerprint}</output>{/if}
  {#if state.state==='owner'}
   <button class="secondary-button" disabled={busy} on:click={()=>{fingerprintChecked=false;action(ReviewV3DeviceRequest);}}>Выбрать подписанный запрос</button>
   <label class="check"><input type="checkbox" bind:checked={fingerprintChecked}/>Сверил отпечаток запроса на обоих устройствах</label>
   <button class="primary-button" disabled={busy||!password||!fingerprintChecked||!state.requestFingerprint} on:click={()=>action(()=>IssueV3DeviceAnswer(password,code,state.requestFingerprint),'Ответ сохранён. Передайте его только подключаемому устройству.')}>Подтвердить устройство и сохранить ответ</button>
  {:else}
   <button class="secondary-button" disabled={busy} on:click={()=>action(SaveV3DeviceRequest)}>Сохранить подписанный запрос</button>
   <label class="check"><input type="checkbox" bind:checked={fingerprintChecked}/>Сверил отпечаток владельца и мой запрос с Windows владельца</label>
   <button class="primary-button" disabled={busy||!password||!fingerprintChecked} on:click={()=>action(()=>AcceptV3DeviceAnswer(password,code,state.fingerprint),'Подпись и снимок проверены. Настройте доступ к реле.')}>Проверить и принять файл ответа</button>
  {/if}
  {#if state.peers?.length===2}
   <h3>Частное HTTPS-реле</h3><p>Настройка не отправляет запросов. Администратор выдаёт отдельный токен каждому ID устройства.</p>
   <label>HTTPS-адрес реле<input type="url" autocomplete="off" bind:value={relay}/></label><label>Токен этого устройства<input type="password" autocomplete="off" maxlength="64" bind:value={token}/></label><label>Доверенный сертификат CA (PEM; пусто для системного доверия)<textarea rows="3" bind:value={ca}/></label>
   <button class="primary-button" disabled={busy||!password||!token} on:click={()=>action(()=>ConfigureV3Relay(password,code,relay,token,ca),'Привязка сохранена. Разрешите и запустите обмен отдельно.')}>Сохранить привязку реле</button>
  {/if}
  <label class="check"><input type="checkbox" bind:checked={cancelChecked}/>Отменить настройку и удалить только эту неподключённую копию. Исходный v2 сохранён; уже выданный снимок может остаться у получателя.</label>
  <button class="secondary-button" disabled={busy||!password||!cancelChecked} on:click={()=>action(()=>CancelV3DeviceSetup(password,code),'Настройка отменена. Открыт исходный v2 без сетевых запросов.')}>Отменить настройку устройства</button>
 {:else if ['ready','disconnected','disconnect-pending','removal-pending'].includes(state.state)}
  <dl><dt>ID этого устройства</dt><dd class="fingerprint">{state.deviceID}</dd><dt>Реле</dt><dd>{state.relayURL}</dd><dt>Очередь отправки</dt><dd>{state.queue}</dd><dt>Ожидание зависимостей</dt><dd>{state.pending}</dd><dt>Курсор / поколение</dt><dd>{state.cursor} / {state.generation}</dd></dl>
  {#if state.state==='ready'}
   <label class="check"><input type="checkbox" checked={state.enabled} disabled={busy} on:change={e=>{const enabled=e.currentTarget.checked;action(()=>SetV3ExchangeEnabled(state.sessionID,enabled));}}/>Разрешаю обмен с этим реле в текущей разблокированной сессии</label>
   <div class="button-row"><button class="primary-button" disabled={busy||!state.enabled||state.paused} on:click={()=>action(()=>RunV3Exchange(state.sessionID),'Один цикл завершён. Очередь и курсор перечитаны из SQLite.')}>Выполнить обмен</button><button class="secondary-button" on:click={pause}>{state.paused?'Снять паузу':'Приостановить обмен'}</button></div>
   <h3>Контрольная точка для отключённого устройства</h3><p>Экспорт сверит снимок с журналом реле до текущего курсора. Файл зашифрован и подписан ключом этого устройства. При новых локальных правках сначала завершите обмен.</p>
   <button class="secondary-button" disabled={busy||!password||!state.enabled||state.paused||state.pending>0} on:click={()=>action(()=>ExportV3ReconnectCheckpoint(state.sessionID,password,code))}>Экспортировать подписанную контрольную точку</button>
   <label class="check"><input type="checkbox" bind:checked={disconnectChecked}/>Хочу отключить обмен с сохранением записей и очереди</label><button class="secondary-button" disabled={busy||!disconnectChecked||state.conflicts?.length>0} on:click={()=>action(()=>DisconnectV3Exchange(state.sessionID),'Обмен отключён. Сохранённая очередь не отправляется.')}>Отключить обмен</button>
  {:else if state.state==='disconnect-pending'}
   <p>Сетевая сессия закрыта, запись отключения ещё не подтверждена. Повторите запись; очередь сохранена.</p><button class="primary-button" disabled={busy} on:click={()=>action(()=>DisconnectV3Exchange(state.sessionID))}>Повторить отключение</button>
  {:else if state.state==='removal-pending'}
   <p>Отзыв сохранён, обмен и локальные правки приостановлены. Восстановите сеть и повторите отзыв того же устройства ниже. После потери ответа доступ на реле уже мог быть отозван.</p>
  {:else}
   <h3>Сверка с подключённым устройством</h3><p>Выберите подписанную контрольную точку. Проверка выполняется по уже доверенному составу устройств без обращения к реле. Импорт только готовит сверку; применение и повторное подключение выполняются отдельно.</p>
   <button class="secondary-button" disabled={busy} on:click={()=>action(async()=>{const value=await ImportV3ReconnectCheckpoint(state.sessionID);if(alive&&value?.checkpointSHA256){reconnectReview=value;reconnectFlow=null;reconnectApplyChecked=false;reconnectSendChecked=false;}})}>Проверить файл контрольной точки</button>
   {#if reconnectReview}<div role="status"><p>Подпись проверена. Курсор: {reconnectReview.cursor}. {reconnectReview.comparison==='match'?'Снимки совпадают.':reconnectReview.comparison==='mismatch'?'Снимки различаются.':'Сверка отложена: есть неразрешённые зависимости.'}</p><p>Локальных отправок: {reconnectReview.unsent}; ожидающих изменений: {reconnectReview.pending}.</p><p class="fingerprint">SHA-256: {reconnectReview.checkpointSHA256}</p></div>{/if}
   {#if reconnectReview||reconnectFlow}
    <p>«Сверить» разрешает ограниченное чтение текущего HTTPS-реле. Отправка потребует отдельного согласия, включения обмена и явного запуска.</p>
    <button class="secondary-button" disabled={busy} on:click={()=>reconnectAction(()=>ReviewV3Reconnect(state.sessionID))}>Сверить с HTTPS-реле</button>
   {/if}
   {#if reconnectFlow?.stage==='review'}
    <p>Проверен префикс до курсора {reconnectFlow.cursor}. Изменившихся записей: {reconnectFlow.records}. Останется локальных отправок: {reconnectFlow.remaining}.</p>
    <label class="check"><input type="checkbox" bind:checked={reconnectApplyChecked}/>Согласен применить показанную сверку, сохранив обмен выключенным</label>
    <button class="primary-button" disabled={busy||!reconnectApplyChecked} on:click={()=>reconnectAction(()=>ApplyV3ReconnectReview(state.sessionID,reconnectFlow.token))}>Применить проверенную сверку</button>
   {:else if reconnectFlow?.stage==='send'||reconnectFlow?.stage==='matching'}
    {#if reconnectFlow.stage==='send'}<p>Осталось сохранённых операций: {reconnectFlow.remaining}. Будут отправлены их исходные байты в прежнем порядке.</p>{:else}<p>Контрольная точка совпала. Неотправленных операций нет.</p>{/if}
    <label class="check"><input type="checkbox" bind:checked={reconnectSendChecked}/>{reconnectFlow.stage==='send'?'Отдельно согласен отправить показанную очередь после включения и запуска обмена':'Подтверждаю совпавшую контрольную точку для повторного подключения'}</label>
    <button class="primary-button" disabled={busy||!reconnectSendChecked} on:click={()=>reconnectAction(()=>ResumeV3Reconnect(state.sessionID,reconnectFlow.token))}>Подготовить повторное подключение</button>
   {/if}
   <p>Для локального продолжения также доступен экспорт v2.</p>
   <button class="primary-button" disabled={busy||!password||state.conflicts?.length>0} on:click={()=>action(()=>ExportV3AndReturnLocal(password,code),'Проверенный экспорт сохранён. Открыта локальная копия v2 без сетевой сессии.')}>Экспортировать v2 и продолжить локально</button>
  {/if}
  {#if ['ready','disconnected','removal-pending'].includes(state.state)}
   <details><summary>Исправить доступ или доверие TLS для этого реле</summary><p>Адрес и журнал сохраняются. Сетевой проверки нет; потребуется новое согласие на обмен или повторная сверка.</p><label>Новый токен этого устройства<input type="password" autocomplete="off" maxlength="64" bind:value={token}/></label><label>Доверенный CA (PEM)<textarea rows="3" bind:value={ca}/></label><button class="secondary-button" disabled={busy||!password||!token} on:click={()=>action(()=>UpdateV3RelayAccess(password,code,token,ca),'Доступ обновлён. Повторите сверку или разрешите обмен отдельно.')}>Обновить доступ к реле</button></details>
  {/if}
  {#if state.conflicts?.length}<h3>Конфликты ({state.conflicts.length})</h3><p>Выбор учитывает все версии, включая удаление. До решения конфликт не попадает в обычный список или экспорт.</p>{#each state.conflicts as conflict}<fieldset disabled={busy||state.state!=='ready'}><legend>Запись {conflict.recordID}</legend>{#each conflict.versions as v}<div class="conflict"><span>{v.deleted?'Удалено':v.title} {v.login||''}</span><small class="fingerprint">{v.id}</small>{#if !v.deleted}<button class="secondary-button" on:click={()=>inspect(conflict.recordID,v.id)}>Посмотреть вариант</button>{/if}<button class="secondary-button" on:click={()=>action(()=>ResolveV3Conflict(conflict.recordID,v.id,state.generation),'Решение сохранено в очереди; запустите обмен отдельно.')}>Оставить {v.deleted?'удаление':'этот вариант'}</button></div>{/each}</fieldset>{/each}{/if}
 {:else if state.state==='local-v2-copy'}
  <p>Локальная копия открыта. Изменения сохраняются в зашифрованном v2, сетевого обмена нет. Экспорт храните отдельно; исходник до миграции сохранён.</p><button class="primary-button" disabled={busy} on:click={()=>action(ExportV3LocalBackup)}>Экспортировать локальную копию v2</button>
 {/if}
 {#if inspected}<fieldset aria-label="Просмотр варианта"><legend>Выбранный вариант</legend><p>{inspected.title} · {inspected.login}</p><label>Пароль этого варианта<input readonly type={showVariantPassword?'text':'password'} value={inspected.password} autocomplete="off"/></label><button class="text-button" on:click={()=>showVariantPassword=!showVariantPassword}>{showVariantPassword?'Скрыть пароль варианта':'Показать пароль варианта'}</button><button class="text-button" on:click={()=>{inspected.password='';inspected=null;showVariantPassword=false;}}>Закрыть просмотр варианта</button></fieldset>{/if}
 {#if state.peers?.length}<h3>Подтверждённые устройства</h3>{#each state.peers as peer}<p class="fingerprint">{peer.id} {peer.owner?'· владелец':''}</p>{#if !peer.owner&&state.canRevoke&&['ready','removal-pending'].includes(state.state)}<label class="check"><input type="checkbox" bind:checked={revokeChecked}/>Подтверждаю отзыв этого устройства и смену эпохи</label><button class="secondary-button" disabled={busy||!password||!revokeChecked||state.queue>0||state.conflicts?.length>0} on:click={()=>action(()=>RevokeV3Device(state.sessionID,password,code,peer.id),'Доступ отозван, установлена новая эпоха. Разрешите обмен отдельно.')}>Отозвать устройство</button>{/if}{/each}{/if}
 {#if !['local-v2','closed','loading'].includes(state.state)}<button class="secondary-button" disabled={busy} on:click={()=>dispatch('records')}>Открыть список записей</button>{/if}
</section>
<style>
 .devices-panel{padding:24px;display:grid;gap:14px}.state-row{display:flex;justify-content:space-between;align-items:center;gap:16px}.devices-panel label{display:grid;gap:6px}.devices-panel .check{display:flex;align-items:flex-start;gap:10px}.check input{width:auto}.credentials{display:grid;grid-template-columns:2fr 1fr;gap:12px;border:1px solid var(--border);padding:16px}.devices-panel input,.devices-panel textarea{font:inherit;padding:10px;border:1px solid var(--border);border-radius:8px;background:var(--surface);color:inherit}.fingerprint{font-family:monospace;overflow-wrap:anywhere;user-select:text}.device-error{padding:16px;border:1px solid #b94a48;border-radius:8px}.conflict{display:grid;gap:8px;margin:12px 0}dl{display:grid;grid-template-columns:1fr 2fr;gap:8px}dd{margin:0}@media(max-width:700px){.credentials{grid-template-columns:1fr}.state-row{align-items:flex-start;flex-direction:column}dl{grid-template-columns:1fr}}
</style>
