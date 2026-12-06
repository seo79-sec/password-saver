import {test,expect} from '@playwright/test';
import {installBridge,unlock} from './bridge.js';
const ready={state:'ready',sessionID:'synthetic-desktop-session',fingerprint:'b'.repeat(64),deviceID:'1'.repeat(32),relayURL:'https://localhost:8443',queue:2,pending:0,cursor:4,generation:31,enabled:false,paused:false,peers:[{id:'1'.repeat(32),owner:true},{id:'2'.repeat(32),owner:false}],canRevoke:true,conflicts:[]};
const calls=(page,name)=>page.evaluate(name=>window.mock.calls.filter(c=>c.name===name),name);
async function devices(page,options={}){await installBridge(page,options);await page.goto('/');await unlock(page);await page.getByRole('navigation').getByRole('button',{name:'Устройства',exact:true}).click();await expect(page.getByRole('button',{name:'Обновить состояние'})).toBeEnabled();}

test('exchange is explicit and pause never starts a run',async({page})=>{
 await devices(page,{devices:ready});
 expect(await calls(page,'RunV3Exchange')).toHaveLength(0);
 const run=page.getByRole('button',{name:'Выполнить обмен',exact:true});await expect(run).toBeDisabled();
 await page.getByLabel('Разрешаю обмен с этим реле в текущей разблокированной сессии').check();await expect(run).toBeEnabled();
 expect(await calls(page,'RunV3Exchange')).toHaveLength(0);
 await run.click();await expect(page.getByRole('status')).toContainText('Один цикл завершён');
 expect(await calls(page,'RunV3Exchange')).toHaveLength(1);expect((await calls(page,'RunV3Exchange'))[0].args).toEqual(['synthetic-desktop-session']);
 await page.getByRole('button',{name:'Приостановить обмен',exact:true}).click();await expect(run).toBeDisabled();
 await page.getByRole('button',{name:'Снять паузу',exact:true}).click();await expect(run).toBeEnabled();
 expect(await calls(page,'RunV3Exchange')).toHaveLength(1);expect((await calls(page,'RunV3Exchange'))[0].args).toEqual(['synthetic-desktop-session']);
});

test('pause can cancel a busy exchange and fields disappear on lock',async({page})=>{
 await devices(page,{devices:{...ready,enabled:true},delayDeviceRun:true});
 await page.getByLabel('Мастер-пароль',{exact:true}).fill('Synthetic-master!42');
 await page.getByRole('button',{name:'Выполнить обмен',exact:true}).click();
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
 await expect(page.getByRole('button',{name:'Выполнить обмен',exact:true})).toHaveCount(0);
 await page.getByLabel('Мастер-пароль',{exact:true}).fill('Synthetic-master!42');
 await page.getByRole('button',{name:'Экспортировать v2 и продолжить локально',exact:true}).click();
 await expect(page.getByRole('heading',{name:'Локальная копия v2',exact:true})).toBeVisible();
 expect((await calls(page,'ExportV3AndReturnLocal'))[0].args).toEqual(['Synthetic-master!42','']);
 expect(await calls(page,'RunV3Exchange')).toHaveLength(0);
});
