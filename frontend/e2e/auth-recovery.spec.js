import { test, expect } from '@playwright/test';
import { installBridge, unlock } from './bridge.js';

const newPassword = 'Synthetic-new-auth-password';

function calls(page, name) {
  return page.evaluate(name => window.mock.calls.filter(call => call.name === name), name);
}

test('unlocked settings registers, replaces, and disables authenticator recovery with password and TOTP', async ({ page }) => {
  await installBridge(page);
  await page.goto('/');
  await unlock(page);
  await page.getByRole('navigation').getByRole('button', { name: 'Настройки', exact: true }).click();
  await page.getByRole('button', { name: 'Ключ восстановления', exact: true }).click();

  const dialog = page.getByRole('dialog', { name: 'Ключ восстановления', exact: true });
  await dialog.getByLabel('Действие').selectOption('auth-register');
  await expect(dialog).toContainText('пока не подключён');
  await dialog.getByLabel('Название аутентификатора (необязательно)').fill('Windows Hello PC');
  await dialog.getByLabel('Текущий мастер-пароль').fill('Synthetic-current-password');
  await dialog.getByLabel('Код TOTP', { exact: true }).fill('123456');
  await dialog.getByRole('button', { name: 'Подключить аутентификатор', exact: true }).click();

  await expect(dialog.getByRole('status')).toContainText('Windows Hello PC');
  await expect(dialog).toContainText('Подключённый аутентификатор: Windows Hello PC');
  expect(await calls(page, 'RegisterAuthRecovery')).toHaveLength(1);

  await dialog.getByLabel('Действие').selectOption('auth-disable');
  await dialog.getByLabel('Текущий мастер-пароль').fill('Synthetic-current-password');
  await dialog.getByLabel('Код TOTP', { exact: true }).fill('123456');
  await dialog.getByRole('button', { name: 'Отключить аутентификатор', exact: true }).click();

  await expect(dialog.getByRole('status')).toHaveText('Восстановление с аутентификатором отключено.');
  expect(await calls(page, 'DisableAuthRecovery')).toHaveLength(1);
});

test('locked recovery via authenticator enforces separate confirmation and handles cancel cleanly', async ({ page }) => {
  await installBridge(page, {
    vault: { authRecoveryConfigured: true, authRecoveryLabel: 'Windows Hello' },
    authRecovery: {
      windowsHelloRecovery: true,
      backupWindowsHelloRecovery: true,
      backupLabel: 'Windows Hello',
    },
  });
  await page.goto('/');
  await page.getByRole('button', { name: 'Забыли мастер-пароль? Восстановить по ключу', exact: true }).click();

  const dialog = page.getByRole('dialog', { name: 'Восстановление по ключу', exact: true });
  await expect(dialog.getByRole('option', {name:'Восстановить через Windows Hello',exact:true})).toBeAttached();
  await dialog.getByLabel('Способ восстановления').selectOption('authenticator');
  await expect(dialog).toContainText('Windows Hello');
  await expect(dialog.getByLabel('Сохранённый ключ восстановления')).toHaveCount(0);

  // Simulate user cancelling OS WebAuthn prompt -> clear message, no confirmation step.
  await page.evaluate(() => { window.mock.errors = { PrepareAuthRecoveryReset: 'подтверждение аутентификатора отменено пользователем' }; });
  await dialog.getByLabel('Новый мастер-пароль', { exact: true }).fill(newPassword);
  await dialog.getByLabel('Повторите новый мастер-пароль', { exact: true }).fill(newPassword);
  await dialog.getByLabel('Код TOTP выбранной версии, если он включён').fill('123456');
  await dialog.getByRole('button', { name: 'Подтвердить аутентификатор и подготовить', exact: true }).click();

  await expect(dialog.getByRole('alert')).toContainText('Подтверждение аутентификатора отменено');
  await expect(dialog.getByRole('button', { name: 'Подтвердить смену пароля' })).toHaveCount(0);

  // Clear error and run explicit .bak recovery through PrepareAuthRecoveryReset -> ConfirmRecoveryKeyReset.
  await page.evaluate(() => { window.mock.errors = {}; });
  await dialog.getByRole('checkbox', { name: /Использовать .bak/ }).check();
  await dialog.getByLabel('Новый мастер-пароль', { exact: true }).fill(newPassword);
  await dialog.getByLabel('Повторите новый мастер-пароль', { exact: true }).fill(newPassword);
  await dialog.getByLabel('Код TOTP выбранной версии, если он включён').fill('123456');
  await dialog.getByRole('button', { name: 'Подтвердить аутентификатор и подготовить', exact: true }).click();

  await expect(dialog.getByRole('button', { name: 'Подтвердить смену пароля' })).toBeVisible();
  const prepareCalls = await calls(page, 'PrepareAuthRecoveryReset');
  expect(prepareCalls.at(-1).args).toEqual(['123456', newPassword, newPassword, true]);
  expect(await calls(page, 'ConfirmRecoveryKeyReset')).toHaveLength(0);

  await dialog.getByRole('button', { name: 'Подтвердить смену пароля' }).click();
  await expect(dialog).toHaveCount(0);
  expect(await calls(page, 'ConfirmRecoveryKeyReset')).toEqual([
    { name: 'ConfirmRecoveryKeyReset', args: ['synthetic-auth-confirmation'] },
  ]);
});

test('Windows Hello recovery is offered only for the copy with a registered slot', async ({page}) => {
  await installBridge(page, {authRecovery: {
    configured:false, backupConfigured:true,
    backupWindowsHelloRecovery:true, backupLabel:'Windows Hello',
  }});
  await page.goto('/');
  await page.getByRole('button', {name:'Забыли мастер-пароль? Восстановить по ключу',exact:true}).click();
  const dialog = page.getByRole('dialog',{name:'Восстановление по ключу',exact:true});
  const backup = dialog.getByRole('checkbox',{name:/Использовать .bak/});
  const hello = dialog.getByRole('option',{name:'Восстановить через Windows Hello',exact:true});
  await expect(hello).toHaveCount(0);
  await backup.check();
  await expect(hello).toBeAttached();
  await dialog.getByLabel('Способ восстановления').selectOption('authenticator');
  await backup.uncheck();
  await expect(hello).toHaveCount(0);
  await expect(dialog.getByLabel('Способ восстановления')).toHaveValue('key');
});
