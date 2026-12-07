import {test,expect} from '@playwright/test';
import {installBridge,unlock} from './bridge.js';
const ready={state:'ready',sessionID:'synthetic-desktop-session',fingerprint:'b'.repeat(64),deviceID:'1'.repeat(32),relayURL:'https://localhost:8443',queue:2,pending:0,cursor:4,generation:31,enabled:false,paused:false,peers:[{id:'1'.repeat(32),owner:true},{id:'2'.repeat(32),owner:false}],canRevoke:true,conflicts:[]};
const calls=(page,name)=>page.evaluate(name=>window.mock.calls.filter(c=>c.name===name),name);

for(const empty of [false,true])test(`HTTPS reconnect requires review, application and separate ${empty?'point':'queue'} consent`,async({page})=>{
 await devices(page,{devices:{...ready,state:'disconnected'},emptyReconnectQueue:empty});
 await page.getByRole('button',{name:'Проверить файл контрольной точки',exact:true}).click();
 expect(await calls(page,'ReviewV3Reconnect')).toHaveLength(0);
 await page.getByRole('button',{name:'Сверить с HTTPS-реле',exact:true}).click();
 expect(await calls(page,'SetV3ExchangeEnabled')).toHaveLength(0);expect(await calls(page,'RunV3Exchange')).toHaveLength(0);
 const apply=page.getByRole('button',{name:'Применить проверенную сверку',exact:true});await expect(apply).toBeDisabled();
 await page.getByLabel('Согласен применить показанную сверку, сохранив обмен выключенным').check();await apply.click();
 expect((await calls(page,'ApplyV3ReconnectReview'))[0].args).toEqual(['synthetic-desktop-session','review-capability']);
 const resume=page.getByRole('button',{name:'Подготовить повторное подключение',exact:true});await expect(resume).toBeDisabled();
 await page.getByLabel(empty?'Подтверждаю совпавшую контрольную точку для повторного подключения':'Отдельно согласен отправить показанную очередь после включения и запуска обмена').check();await resume.click();
 expect((await calls(page,'ResumeV3Reconnect'))[0].args).toEqual(['synthetic-desktop-session','consent-capability']);
 const run=page.getByRole('button',{name:'Запустить обмен',exact:true});await expect(run).toBeDisabled();
 expect(await calls(page,'RunV3Exchange')).toHaveLength(0);
 await page.getByLabel('Разрешаю обмен с этим реле в текущей разблокированной сессии').check();await run.click();
 expect((await calls(page,'RunV3Exchange'))[0].args).toEqual(['resumed-desktop-session']);
 await expect(page.getByText('Успешно: отправлено', {exact:false})).toBeVisible();
});

test('locking cancels display of a late HTTPS review',async({page})=>{
 await devices(page,{devices:{...ready,state:'disconnected'},delayReconnectReview:true});
 await page.getByRole('button',{name:'Проверить файл контрольной точки',exact:true}).click();
 await page.getByRole('button',{name:'Сверить с HTTPS-реле',exact:true}).click();
 await expect.poll(()=>page.evaluate(()=>typeof window.mock.resolveReconnectReview)).toBe('function');
 await page.getByRole('button',{name:'Заблокировать',exact:true}).click();
 await page.evaluate(()=>window.mock.resolveReconnectReview({token:'late-review',generation:31,stage:'review',cursor:9,remaining:2,records:1}));
 await expect(page.getByRole('button',{name:'Применить проверенную сверку',exact:true})).toHaveCount(0);
 expect(await calls(page,'ApplyV3ReconnectReview')).toHaveLength(0);expect(await calls(page,'RunV3Exchange')).toHaveLength(0);
});

test('checkpoint export requires opt-in and reports ahead snapshot without running exchange',async({page})=>{
 await devices(page,{devices:ready});
 const exportPoint=page.getByRole('button',{name:'Экспортировать подписанную контрольную точку',exact:true});
 await page.getByLabel('Мастер-пароль',{exact:true}).fill('Synthetic-master!42');
 await expect(exportPoint).toBeDisabled();
 await page.getByLabel('Разрешаю обмен с этим реле в текущей разблокированной сессии').check();
 await page.getByLabel('Мастер-пароль',{exact:true}).fill('Synthetic-master!42');
 await page.evaluate(()=>window.mock.errors={ExportV3ReconnectCheckpoint:'Снимок содержит правки сверх проверенного курсора. Сначала завершите штатный обмен и повторите экспорт'});
 await exportPoint.click();await expect(page.getByRole('alert')).toContainText('Сначала завершите штатный обмен');
 expect((await calls(page,'ExportV3ReconnectCheckpoint'))[0].args).toEqual(['synthetic-desktop-session','Synthetic-master!42','']);
 expect(await calls(page,'RunV3Exchange')).toHaveLength(0);
 await page.evaluate(()=>window.mock.errors={});
 await page.getByLabel('Мастер-пароль',{exact:true}).fill('Synthetic-master!42');
 await exportPoint.click();await expect(page.getByRole('status')).toContainText('reconnect-checkpoint.cbor');
 expect(await calls(page,'RunV3Exchange')).toHaveLength(0);
});

test('offline checkpoint import shows signed cursor without applying or reconnecting',async({page})=>{
 await devices(page,{devices:{...ready,state:'disconnected'}});
 await page.getByRole('button',{name:'Проверить файл контрольной точки',exact:true}).click();
 await expect(page.getByRole('status')).toContainText('Подпись проверена. Курсор: 9. Снимки различаются.');
 await expect(page.getByRole('status')).toContainText('Локальных отправок: 2');
 expect((await calls(page,'ImportV3ReconnectCheckpoint'))[0].args).toEqual(['synthetic-desktop-session']);
 expect(await calls(page,'RunV3Exchange')).toHaveLength(0);
 expect(await calls(page,'SetV3ExchangeEnabled')).toHaveLength(0);
 await expect(page.getByRole('heading',{name:'Обмен отключён',exact:true})).toBeVisible();
});

test('cancelled checkpoint dialog does not report a verified signature',async({page})=>{
 await devices(page,{devices:{...ready,state:'disconnected'},cancelReconnectImport:true});
 await page.getByRole('button',{name:'Проверить файл контрольной точки',exact:true}).click();
 await expect(page.getByRole('button',{name:'Проверить файл контрольной точки',exact:true})).toBeEnabled();
 await expect(page.getByText('Подпись проверена.',{exact:false})).toHaveCount(0);
 expect(await calls(page,'RunV3Exchange')).toHaveLength(0);
});

test('late checkpoint verification cannot appear after lock',async({page})=>{
 await devices(page,{devices:{...ready,state:'disconnected'},delayReconnectImport:true});
 await page.getByRole('button',{name:'Проверить файл контрольной точки',exact:true}).click();
 await expect.poll(()=>page.evaluate(()=>typeof window.mock.resolveReconnectImport)).toBe('function');
 await page.getByRole('button',{name:'Заблокировать',exact:true}).click();
 await page.evaluate(()=>window.mock.resolveReconnectImport({cursor:9,checkpointSHA256:'c'.repeat(64),comparison:'match',unsent:0,pending:0}));
 await expect(page.getByText('Подпись проверена.',{exact:false})).toHaveCount(0);
 expect(await calls(page,'RunV3Exchange')).toHaveLength(0);
});
async function devices(page,options={}){await installBridge(page,options);await page.goto('/');await unlock(page);await page.getByRole('navigation').getByRole('button',{name:'Устройства',exact:true}).click();await expect(page.getByRole('button',{name:'Обновить состояние'})).toBeEnabled();}

test('exchange is explicit and pause never starts a run',async({page})=>{
 await devices(page,{devices:ready});
 expect(await calls(page,'RunV3Exchange')).toHaveLength(0);
 const run=page.getByRole('button',{name:'Запустить обмен',exact:true});await expect(run).toBeDisabled();
 await page.getByLabel('Разрешаю обмен с этим реле в текущей разблокированной сессии').check();await expect(run).toBeEnabled();
 expect(await calls(page,'RunV3Exchange')).toHaveLength(0);
 await run.click();await expect(page.getByRole('status')).toContainText('Один цикл завершён');
 await expect(page.getByText('Успешно: отправлено 1, получено до курсора 5, в очереди 1.')).toBeVisible();
 expect(await calls(page,'RunV3Exchange')).toHaveLength(1);expect((await calls(page,'RunV3Exchange'))[0].args).toEqual(['synthetic-desktop-session']);
 await page.getByRole('button',{name:'Приостановить обмен',exact:true}).click();await expect(run).toBeDisabled();
 await page.getByRole('button',{name:'Снять паузу',exact:true}).click();await expect(run).toBeEnabled();
 expect(await calls(page,'RunV3Exchange')).toHaveLength(1);expect((await calls(page,'RunV3Exchange'))[0].args).toEqual(['synthetic-desktop-session']);
});

test('pause can cancel a busy exchange and fields disappear on lock',async({page})=>{
 await devices(page,{devices:{...ready,enabled:true},delayDeviceRun:true});
 await page.getByLabel('Мастер-пароль',{exact:true}).fill('Synthetic-master!42');
 await page.getByRole('button',{name:'Запустить обмен',exact:true}).click();
 await expect.poll(()=>page.evaluate(()=>typeof window.mock.resolveDeviceRun)).toBe('function');
 await page.getByRole('button',{name:'Приостановить обмен',exact:true}).click();await expect(page.getByRole('button',{name:'Снять паузу'})).toBeVisible();
 await page.getByRole('button',{name:'Заблокировать',exact:true}).click();
 await expect(page.getByRole('region',{name:'Управление устройствами'})).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Разблокировать',exact:true})).toBeVisible();
});

test('conflict decision includes observed SQLite generation',async({page})=>{
 const conflicts=[{recordID:'3'.repeat(32),versions:[{id:'4'.repeat(64),deleted:false,title:'Synthetic conflicting title',login:'synthetic@example.test'},{id:'5'.repeat(64),deleted:true,title:'',login:''}]}];
 await devices(page,{devices:{...ready,conflicts}});
 await expect(page.getByRole('heading',{name:'Конфликты (1)'})).toBeVisible();
 await expect(page.getByRole('button',{name:'Отключить обмен',exact:true})).toBeDisabled();
 await page.getByRole('button',{name:'Оставить удаление',exact:true}).click();
 expect((await calls(page,'ResolveV3Conflict'))[0].args).toEqual(['3'.repeat(32),'5'.repeat(64),31]);
 expect(await calls(page,'RunV3Exchange')).toHaveLength(0);
});

test('late migration preparation is cancelled after lock',async({page})=>{
 await devices(page,{delayDevicePrepare:true});
 await page.getByLabel('Что сделать на этом компьютере?').selectOption('owner');
 await page.getByLabel('Мастер-пароль',{exact:true}).fill('Synthetic-master!42');
 await page.getByRole('button',{name:'Подготовить перенос в v3',exact:true}).click();
 await expect.poll(()=>page.evaluate(()=>typeof window.mock.resolveDevicePrepare)).toBe('function');
 await page.getByRole('button',{name:'Заблокировать',exact:true}).click();
 await page.evaluate(()=>window.mock.resolveDevicePrepare({token:'late-device-preview',count:2,sourceSHA256:'a'.repeat(64)}));
 await expect.poll(()=>calls(page,'CancelV3DevicesPreparation')).toEqual([{name:'CancelV3DevicesPreparation',args:['late-device-preview']}]);
 expect(await calls(page,'ConfirmV3Devices')).toHaveLength(0);
 await expect(page.getByText('Проверенный перенос',{exact:true})).toHaveCount(0);
});

test('disconnected copy offers verified local export without reconnecting',async({page})=>{
 await devices(page,{devices:{...ready,state:'disconnected'}});
 await expect(page.getByRole('button',{name:'Запустить обмен',exact:true})).toHaveCount(0);
 await page.getByLabel('Мастер-пароль',{exact:true}).fill('Synthetic-master!42');
 await page.getByRole('button',{name:'Экспортировать v2 и продолжить локально',exact:true}).click();
 await expect(page.getByRole('heading',{name:'Локальная копия v2',exact:true})).toBeVisible();
 expect((await calls(page,'ExportV3AndReturnLocal'))[0].args).toEqual(['Synthetic-master!42','']);
 expect(await calls(page,'RunV3Exchange')).toHaveLength(0);
});

test('device revocation requires fresh password and passes credentials to backend',async({page})=>{
 await devices(page,{devices:{...ready,queue:0}});
 const revoke=page.getByRole('button',{name:'Отозвать устройство',exact:true});
 await expect(revoke).toBeDisabled();
 await page.getByLabel('Подтверждаю отзыв этого устройства и смену эпохи').check();
 await expect(revoke).toBeDisabled();
 await page.getByLabel('Мастер-пароль',{exact:true}).fill('Synthetic-master!42');
 await page.getByLabel('Код TOTP, если включён',{exact:true}).fill('123456');
 await expect(revoke).toBeEnabled();
 await revoke.click();
 expect((await calls(page,'RevokeV3Device'))[0].args).toEqual(['synthetic-desktop-session','Synthetic-master!42','123456','2'.repeat(32)]);
});

test('relay TLS/token update stays available while disconnected and removal-pending',async({page})=>{
 for(const stateName of ['disconnected','removal-pending']){
  await devices(page,{devices:{...ready,state:stateName}});
  await page.getByText('Исправить доступ или доверие TLS для этого реле').click();
  await expect(page.getByRole('button',{name:'Обновить доступ к реле',exact:true})).toBeVisible();
 }
});

test('active v3 workspace hides v2 export/import and TOTP setup in Storage and Security views',async({page})=>{
 await devices(page,{devices:ready});
 await page.getByRole('navigation').getByRole('button',{name:'Хранилища',exact:true}).click();
 await expect(page.getByRole('button',{name:'Проверить целостность копии',exact:true})).toBeVisible();
 await expect(page.getByRole('button',{name:'Экспортировать зашифрованную копию',exact:true})).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Импортировать записи из копии',exact:true})).toHaveCount(0);
 await page.getByRole('navigation').getByRole('button',{name:'Безопасность',exact:true}).click();
 await expect(page.getByRole('button',{name:'Настроить TOTP',exact:true})).toHaveCount(0);
});

test('empty queue with matching checkpoint uses short path directly to session confirmation',async({page})=>{
 await devices(page,{devices:{...ready,state:'disconnected',queue:0},shortPathReconnect:true});
 await page.getByRole('button',{name:'Проверить файл контрольной точки',exact:true}).click();
 await page.getByRole('button',{name:'Сверить с HTTPS-реле',exact:true}).click();
 await expect(page.getByText('Короткий путь: контрольная точка совпала', {exact:false})).toBeVisible();
 await expect(page.getByRole('button',{name:'Применить проверенную сверку',exact:true})).toHaveCount(0);
 const resume=page.getByRole('button',{name:'Подготовить повторное подключение',exact:true});
 await expect(resume).toBeDisabled();
 await page.getByLabel('Подтверждаю совпавшую контрольную точку для повторного подключения').check();
 await resume.click();
 expect(await calls(page,'ApplyV3ReconnectReview')).toHaveLength(0);
 expect((await calls(page,'ResumeV3Reconnect'))[0].args).toEqual(['synthetic-desktop-session','review-capability']);
 await expect(page.getByRole('button',{name:'Запустить обмен',exact:true})).toBeDisabled();
});

test('reconnect review displays per-record diffs and both variants of edit/delete conflict until resolved',async({page})=>{
 const variants=[
  {id:'4'.repeat(64),deleted:false,title:'Локальная правка',login:'local@example.test'},
  {id:'5'.repeat(64),deleted:true,title:'',login:''},
 ];
 const diffs=[{
  recordID:'3'.repeat(32),side:'merged',localVersions:1,localDeletions:0,mergedVersions:2,mergedDeletions:1,
  conflict:true,editDeleteConflict:true,variants,
 }];
 const conflicts=[{recordID:'3'.repeat(32),versions:variants}];
 await devices(page,{devices:{...ready,state:'disconnected'},reconnectDiffs:diffs,reconnectConflictAfterApply:conflicts});
 await page.getByRole('button',{name:'Проверить файл контрольной точки',exact:true}).click();
 await page.getByRole('button',{name:'Сверить с HTTPS-реле',exact:true}).click();
 await expect(page.getByText('Конфликт правки и удаления', {exact:false})).toBeVisible();
 await expect(page.getByText('Локальная правка', {exact:false})).toBeVisible();
 await expect(page.getByText('Удалено', {exact:false})).toBeVisible();
 await page.getByLabel('Согласен применить показанную сверку, сохранив обмен выключенным').check();
 await page.getByRole('button',{name:'Применить проверенную сверку',exact:true}).click();
 await expect(page.getByRole('heading',{name:'Конфликты (1)'})).toBeVisible();
 await expect(page.getByRole('button',{name:'Оставить этот вариант',exact:true})).toBeDisabled();
 await expect(page.getByRole('button',{name:'Оставить удаление',exact:true})).toBeDisabled();
 await page.getByLabel('Отдельно согласен отправить показанную очередь после включения и запуска обмена').check();
 await page.getByRole('button',{name:'Подготовить повторное подключение',exact:true}).click();
 await expect(page.getByRole('button',{name:'Оставить этот вариант',exact:true})).toBeEnabled();
 await expect(page.getByRole('button',{name:'Оставить удаление',exact:true})).toBeEnabled();
});

test('cancel reconnect resets pending UI state and calls Go CancelV3Reconnect',async({page})=>{
 await devices(page,{devices:{...ready,state:'disconnected'}});
 await page.getByRole('button',{name:'Проверить файл контрольной точки',exact:true}).click();
 await page.getByRole('button',{name:'Сверить с HTTPS-реле',exact:true}).click();
 await expect(page.getByRole('button',{name:'Применить проверенную сверку',exact:true})).toBeVisible();
 await page.getByRole('button',{name:'Отменить сверку',exact:true}).click();
 expect((await calls(page,'CancelV3Reconnect'))[0].args).toEqual(['synthetic-desktop-session']);
 await expect(page.getByRole('button',{name:'Применить проверенную сверку',exact:true})).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Сверить с HTTPS-реле',exact:true})).toHaveCount(0);
});

test('reconnect errors show actionable step guidance for TLS, expired access, network drop and generation change',async({page})=>{
 await devices(page,{devices:{...ready,state:'disconnected'}});
 await page.getByRole('button',{name:'Проверить файл контрольной точки',exact:true}).click();

 await page.evaluate(()=>window.mock.errors={ReviewV3Reconnect:'x509: certificate signed by unknown authority'});
 await page.getByRole('button',{name:'Сверить с HTTPS-реле',exact:true}).click();
 await expect(page.getByRole('alert')).toContainText('TLS-сертификат');
 await expect(page.getByRole('alert')).toContainText('Исправить доступ или доверие TLS');

 await page.evaluate(()=>window.mock.errors={ReviewV3Reconnect:'relay returned HTTP status 401'});
 await page.getByRole('button',{name:'Сверить с HTTPS-реле',exact:true}).click();
 await expect(page.getByRole('alert')).toContainText('Доступ к реле отклонён или истёк');
 await expect(page.getByRole('alert')).toContainText('Сверить с HTTPS-реле');

 await page.evaluate(()=>window.mock.errors={ReviewV3Reconnect:'unexpected EOF'});
 await page.getByRole('button',{name:'Сверить с HTTPS-реле',exact:true}).click();
 await expect(page.getByRole('alert')).toContainText('Соединение с HTTPS-реле прервано');

 await page.evaluate(()=>window.mock.errors={});
 await page.getByRole('button',{name:'Сверить с HTTPS-реле',exact:true}).click();
 await page.getByLabel('Согласен применить показанную сверку, сохранив обмен выключенным').check();
 await page.evaluate(()=>window.mock.errors={ApplyV3ReconnectReview:'replica generation changed'});
 await page.getByRole('button',{name:'Применить проверенную сверку',exact:true}).click();
 await expect(page.getByRole('button',{name:'Применить проверенную сверку',exact:true})).toHaveCount(0);
 await expect(page.getByRole('alert').first()).toContainText('Сверить с HTTPS-реле');
});

for(const role of ['owner','recipient'])test('pairing shows only chosen role: '+role,async({page})=>{
 await devices(page);
 await page.getByLabel('Что сделать на этом компьютере?').selectOption(role);
 await expect(page.getByLabel('Что сделать на этом компьютере?')).toHaveValue(role);
 await expect(page.getByRole('button',{name:role==='owner'?'Подготовить перенос в v3':'Открыть приглашение с другого ПК',exact:true})).toBeVisible();
 await expect(page.getByRole('button',{name:role==='recipient'?'Подготовить перенос в v3':'Открыть приглашение с другого ПК',exact:true})).toHaveCount(0);
 await page.getByRole('navigation').getByRole('button',{name:'Мои пароли',exact:true}).click();
 await page.getByRole('navigation').getByRole('button',{name:'Устройства',exact:true}).click();
 await expect(page.getByLabel('Что сделать на этом компьютере?')).toHaveValue(role);
});

test('request creation immediately saves, cancelled save retries identical request without credentials',async({page})=>{
 await devices(page,{cancelDeviceSave:true});
 await page.getByLabel('Что сделать на этом компьютере?').selectOption('recipient');
 await page.getByLabel('Мастер-пароль',{exact:true}).fill('Synthetic-master!42');
 await page.getByLabel('Код TOTP, если включён',{exact:true}).fill('123456');
 await page.getByRole('button',{name:'Обновить состояние',exact:true}).click();
 await page.getByRole('button',{name:'Открыть приглашение с другого ПК',exact:true}).click();
 await expect(page.getByLabel('Мастер-пароль',{exact:true})).toHaveValue('Synthetic-master!42');
 await expect(page.getByLabel('Код TOTP, если включён',{exact:true})).toHaveValue('123456');
 await page.getByRole('button',{name:'Создать и сохранить запрос',exact:true}).click();
 await expect(page.locator('p[role="status"]')).toHaveText('Файл подготовлен. Выберите папку, чтобы сохранить');
 expect((await calls(page,'CreateAndSaveV3DeviceRequest'))[0].args).toEqual(['Synthetic-master!42','123456','b'.repeat(64)]);
 await expect(page.getByLabel('Мастер-пароль',{exact:true})).toHaveValue('');
 await expect(page.getByLabel('Код TOTP, если включён',{exact:true})).toHaveValue('');
 await page.getByRole('button',{name:'Сохранить подготовленный запрос',exact:true}).click();
 await expect(page.locator('p[role="status"]')).toContainText('Запрос сохранён');
 const saves=await calls(page,'NativeSaveDialog');expect(saves).toHaveLength(2);expect(saves[1].args).toEqual(saves[0].args);
 expect(await calls(page,'CreateAndSaveV3DeviceRequest')).toHaveLength(1);
 await expect(page.locator('output').last()).toHaveText('c'.repeat(64));
});

for(const role of ['owner','recipient'])test('unfinished '+role+' role change needs explicit confirmation and returns to selected role',async({page})=>{
 await devices(page,{devices:{state:role,role,sessionID:'pairing-session',fingerprint:'b'.repeat(64),requestFingerprint:role==='recipient'?'c'.repeat(64):'',peers:[],conflicts:[]}});
 const other=role==='owner'?'recipient':'owner';
 await page.getByLabel('Мастер-пароль',{exact:true}).fill('discard-this');
 await page.getByLabel('Что сделать на этом компьютере?').selectOption(other);
 await expect(page.getByText('Сменить роль этого компьютера?',{exact:true})).toBeVisible();
 expect(await calls(page,'SelectV3DeviceRole')).toHaveLength(0);
 await expect(page.getByLabel('Мастер-пароль',{exact:true})).toHaveValue('');
 const confirm=page.getByRole('button',{name:'Подтвердить смену роли',exact:true});await expect(confirm).toBeDisabled();
 await page.getByLabel('Мастер-пароль',{exact:true}).fill('Synthetic-master!42');await confirm.click();
 expect((await calls(page,'SelectV3DeviceRole'))[0].args).toEqual([other,'Synthetic-master!42','']);
 await expect(page.getByLabel('Что сделать на этом компьютере?')).toHaveValue(other);
 await expect(page.getByRole('button',{name:other==='owner'?'Подготовить перенос в v3':'Открыть приглашение с другого ПК',exact:true})).toBeVisible();
});

test('owner request picker preserves password; confirmation prepares and opens save; response retry needs no password',async({page})=>{
 await devices(page,{devices:{state:'owner',role:'owner',fingerprint:'b'.repeat(64),peers:[],conflicts:[]},cancelDeviceSave:true});
 await page.getByLabel('Мастер-пароль',{exact:true}).fill('Synthetic-master!42');
 await page.getByRole('button',{name:'Открыть запрос со второго ПК',exact:true}).click();
 await expect(page.getByLabel('Мастер-пароль',{exact:true})).toHaveValue('Synthetic-master!42');
 await page.getByLabel('Сверил отпечаток запроса на обоих ПК и разрешаю передать записи этому устройству').check();
 await page.getByRole('button',{name:'Подтвердить и сохранить ответ',exact:true}).click();
 await expect(page.locator('p[role="status"]')).toHaveText('Файл подготовлен. Выберите папку, чтобы сохранить');
 expect((await calls(page,'NativeSaveDialog'))[0].args).toEqual(['passwordsaver-answer.cbor']);
 await page.getByRole('button',{name:'Сохранить подготовленный ответ',exact:true}).click();
 await expect(page.locator('p[role="status"]')).toContainText('Ответ сохранён');
 expect(await calls(page,'IssueV3DeviceAnswer')).toHaveLength(1);
});

for(const [error,guide] of [['pairing request is outside its validity interval','Запрос истёк'],['pairing fingerprint mismatch','Запрос для другого ПК']])test('request rejection explains action: '+error,async({page})=>{
 await devices(page,{devices:{state:'owner',role:'owner',fingerprint:'b'.repeat(64),peers:[],conflicts:[]}});
 await page.evaluate(error=>window.mock.errors={ReviewV3DeviceRequest:error},error);
 await page.getByRole('button',{name:'Открыть запрос со второго ПК',exact:true}).click();
 await expect(page.getByRole('alert')).toContainText(guide);
 expect(await calls(page,'IssueV3DeviceAnswer')).toHaveLength(0);
});

test('cancelled response picker never claims file stage completed',async({page})=>{
 await devices(page,{cancelAnswerOpen:true,devices:{state:'recipient',role:'recipient',fingerprint:'b'.repeat(64),requestFingerprint:'c'.repeat(64),peers:[],conflicts:[]}});
 await page.getByLabel('Мастер-пароль',{exact:true}).fill('Synthetic-master!42');
 await page.getByLabel('Сверил отпечаток владельца и мой запрос с первым ПК').check();
 await page.getByRole('button',{name:'Открыть ответ с первого ПК',exact:true}).click();
 await expect(page.getByLabel('Мастер-пароль',{exact:true})).toHaveValue('');
 await expect(page.getByText('Файловый этап завершён',{exact:true})).toHaveCount(0);
 await expect(page.locator('p[role="status"]')).toHaveCount(0);
});

test('locking during request save suppresses late file success and clears UI',async({page})=>{
 await devices(page,{delayDeviceRequestSave:true});
 await page.getByLabel('Что сделать на этом компьютере?').selectOption('recipient');
 await page.getByRole('button',{name:'Открыть приглашение с другого ПК',exact:true}).click();
 await page.getByLabel('Мастер-пароль',{exact:true}).fill('Synthetic-master!42');
 await page.getByRole('button',{name:'Создать и сохранить запрос',exact:true}).click();
 await expect.poll(()=>page.evaluate(()=>typeof window.mock.resolveDeviceRequestSave)).toBe('function');
 await page.getByRole('button',{name:'Заблокировать',exact:true}).click();
 await page.evaluate(()=>window.mock.resolveDeviceRequestSave('passwordsaver-request.cbor'));
 await expect(page.getByText('Запрос сохранён',{exact:false})).toHaveCount(0);
 await expect(page.getByRole('region',{name:'Управление устройствами'})).toHaveCount(0);
});

test('connected device uses existing disconnect/revocation rather than role cancellation',async({page})=>{
 await devices(page,{devices:{...ready,role:'owner'}});
 await expect(page.getByLabel('Что сделать на этом компьютере?')).toBeDisabled();
 await expect(page.getByRole('button',{name:'Отозвать устройство',exact:true})).toBeVisible();
 expect(await calls(page,'SelectV3DeviceRole')).toHaveLength(0);
});

test('changing role with an imported invitation requires confirmation before discarding it',async({page})=>{
 await devices(page);
 await page.getByLabel('Что сделать на этом компьютере?').selectOption('recipient');
 await page.getByRole('button',{name:'Открыть приглашение с другого ПК',exact:true}).click();
 await page.getByLabel('Что сделать на этом компьютере?').selectOption('owner');
 await expect(page.getByRole('heading',{name:'Сменить роль этого компьютера?',exact:true})).toBeVisible();
 expect(await calls(page,'SelectV3DeviceRole')).toHaveLength(1);
 await page.getByRole('button',{name:'Оставить текущую роль',exact:true}).click();
 await expect(page.getByLabel('Что сделать на этом компьютере?')).toHaveValue('recipient');
 await page.getByLabel('Что сделать на этом компьютере?').selectOption('owner');
 await page.getByRole('button',{name:'Подтвердить смену роли',exact:true}).click();
 await expect(page.getByLabel('Что сделать на этом компьютере?')).toHaveValue('owner');
});

test('prepared answer remains savable after relay setup without new password',async({page})=>{
 await devices(page,{devices:{...ready,role:'owner',answerPrepared:true}});
 await page.getByRole('button',{name:'Сохранить подготовленный ответ',exact:true}).click();
 await expect(page.locator('p[role="status"]')).toContainText('Ответ сохранён');
 expect((await calls(page,'SaveV3DeviceAnswer'))[0].args).toEqual([]);
});
