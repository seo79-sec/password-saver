import {test, expect} from '@playwright/test';
import {installBridge} from './bridge.js';

test('Windows Hello cancellation discards a late result and leaves the password action available', async ({page}) => {
  await installBridge(page, {totp:false, vault:{masterPasswordHint:'Лесное озеро'}});
  await page.goto('/');
  await page.evaluate(() => {
    const app = window.go.main.App = Object.create(window.go.main.App);
    app.GetWindowsHelloStatus = async () => ({available:true,enabled:true,message:'Windows Hello доступен'});
    app.BeginWindowsHello = async () => 'synthetic-request';
    app.VerifyWindowsHello = () => new Promise(resolve => window.mock.finishHello = resolve);
    app.CommitWindowsHello = async () => { window.mock.helloApplied = true; };
    app.CancelWindowsHello = async () => { window.mock.helloCanceled = true; };
  });
  await page.getByPlaceholder('Введите мастер-пароль').fill('Synthetic-Master-Pass!42');
  await page.getByRole('button',{name:'Разблокировать'}).click();
  await page.getByRole('button',{name:'Настройки',exact:true}).click();
  await page.getByRole('button',{name:'Удалить подсказку через Windows Hello'}).click();
  const dialog = page.getByRole('dialog',{name:'Удалить подсказку с экрана входа'});
  await dialog.getByRole('button',{name:'Подтвердить через Windows Hello'}).click();
  await expect.poll(() => page.evaluate(() => typeof window.mock.finishHello)).toBe('function');
  await dialog.getByRole('button',{name:'Отмена'}).click();
  await page.evaluate(() => window.mock.finishHello());
  await expect.poll(() => page.evaluate(() => window.mock.helloCanceled)).toBe(true);
  expect(await page.evaluate(() => window.mock.helloApplied)).toBeUndefined();
  await page.getByRole('button',{name:'Подтвердить удаление мастер-паролем'}).click();
  await expect(page.getByRole('dialog').getByLabel('Текущий мастер-пароль')).toBeVisible();
});

test('Windows Hello login waits for TOTP and leaves password login available', async ({page}) => {
  await installBridge(page, {totp:true, vault:{windowsHelloLogin:true}});
  await page.goto('/');
  await page.evaluate(() => {
    const app = window.go.main.App = Object.create(window.go.main.App);
    app.LoginV2WithWindowsHello = async () => {
      window.mock.locked = false;
      window.mock.pending = true;
      return true;
    };
  });
  await expect(page.getByRole('button',{name:'Разблокировать',exact:true})).toBeVisible();
  await page.getByRole('button',{name:'Войти через Windows Hello'}).click();
  await expect(page.getByLabel('Код TOTP',{exact:true})).toBeVisible();
  await expect(page.getByRole('heading',{name:'Мои пароли'})).toHaveCount(0);
  await page.getByLabel('Код TOTP',{exact:true}).fill('123456');
  await page.getByRole('button',{name:'Подтвердить код'}).click();
  await expect(page.getByRole('heading',{name:'Мои пароли'})).toBeVisible();
});
