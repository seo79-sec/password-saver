import { test, expect } from '@playwright/test';
import { installBridge, unlock } from './bridge.js';

async function devices(page,options={}){
 await installBridge(page,options);await page.goto('/');await unlock(page);
 await page.getByRole('navigation').getByRole('button',{name:'Устройства',exact:true}).click();
}
const calls=(page,name)=>page.evaluate(name=>window.mock.calls.filter(c=>c.name===name),name);

test('phone export requires explicit fingerprint comparison and closes on lock',async({page})=>{
 await devices(page);
 await page.getByRole('button',{name:'Передать на телефон',exact:true}).click();
 await expect(page.getByAltText('Одноразовое приглашение для Android')).toBeVisible();
 expect((await calls(page,'BeginPhoneTransfer'))[0].args).toEqual(['192.168.0.106']);
 const fp='a'.repeat(64);
 await page.evaluate(fp=>window.mock.phoneCandidates=[{fingerprint:fp,deviceID:'synthetic-phone'}],fp);
 const approve=page.getByRole('button',{name:'Подтвердить этот телефон'});
 await expect(approve).toBeDisabled();
 expect(await calls(page,'ConfirmPhoneTransfer')).toHaveLength(0);
 await page.getByLabel('Отпечаток совпадает с моим телефоном').check();await approve.click();
 await expect(page.getByRole('status')).toContainText('Передача разрешена');
 expect((await calls(page,'ConfirmPhoneTransfer'))[0].args).toEqual(['synthetic-invitation',fp]);
 await page.getByRole('button',{name:'Заблокировать',exact:true}).click();
 await expect(page.getByAltText('Одноразовое приглашение для Android')).toHaveCount(0);
 await expect.poll(()=>calls(page,'CancelPhoneTransfer')).toEqual([{name:'CancelPhoneTransfer',args:['synthetic-invitation']}]);
});

test('late invitation after lock is cancelled and never displayed',async({page})=>{
 await devices(page,{delayPhoneBegin:true});
 await page.getByRole('button',{name:'Передать на телефон',exact:true}).click();
 await expect.poll(()=>page.evaluate(()=>typeof window.mock.resolvePhoneBegin)).toBe('function');
 await page.getByRole('button',{name:'Заблокировать',exact:true}).click();
 await page.evaluate(()=>window.mock.resolvePhoneBegin({id:'late-invitation',qr:'data:image/png;base64,',count:0,expires:0}));
  await expect.poll(()=>calls(page,'CancelPhoneTransfer')).toEqual([{name:'CancelPhoneTransfer',args:['late-invitation']}]);
  await expect(page.getByAltText('Одноразовое приглашение для Android')).toHaveCount(0);
});

test('phone card button opens QR modal immediately and cleans up on close',async({page})=>{
  await installBridge(page);
  await page.goto('/');
  await unlock(page);
  await page.getByRole('button',{name:/Подключить телефон/}).click();
  const dialog=page.getByRole('dialog',{name:'Подключить телефон по QR-коду'});
  await expect(dialog).toBeVisible();
  await expect(dialog.getByAltText('Одноразовое приглашение для Android')).toBeVisible();
  expect((await calls(page,'BeginPhoneTransfer'))[0].args).toEqual(['192.168.0.106']);
  await dialog.getByRole('button',{name:'Закрыть приглашение',exact:true}).click();
  await expect(dialog).toHaveCount(0);
  await expect.poll(()=>calls(page,'CancelPhoneTransfer')).toEqual([{name:'CancelPhoneTransfer',args:['synthetic-invitation']}]);
});
