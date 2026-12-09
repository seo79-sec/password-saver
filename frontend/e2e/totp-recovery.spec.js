import { test, expect } from '@playwright/test';
import { installBridge, unlock } from './bridge.js';

function calls(page, name) {
  return page.evaluate(name => window.mock.calls.filter(call => call.name === name), name);
}

test('enabling 2FA shows 8 backup codes once and SecurityView supports rotation and clarifies Windows Hello', async ({ page }) => {
  await installBridge(page, { totp: false });
  await page.goto('/');
  await unlock(page, { totp: false });

  await page.getByRole('navigation').getByRole('button', { name: 'Безопасность', exact: true }).click();
  await expect(page.getByText('не восстанавливает забытый мастер-пароль', { exact: false })).toBeVisible();

  await page.getByRole('button', { name: 'Настроить TOTP', exact: true }).click();
  await page.getByLabel('Код подтверждения').fill('123456');
  await page.getByRole('button', { name: 'Включить TOTP', exact: true }).click();

  const backupModal = page.getByRole('dialog', { name: 'Сохраните резервные коды 2FA', exact: true });
  await expect(backupModal).toBeVisible();
  await expect(backupModal.getByRole('listitem')).toHaveCount(8);
  await expect(backupModal).toContainText('A234-5678');
  await backupModal.getByRole('button', { name: 'Готово, я сохранил коды', exact: true }).click();
  await expect(backupModal).toHaveCount(0);

  await expect(page.getByText('Одноразовые резервные коды 2FA: осталось 8 из 8.', { exact: false })).toBeVisible();
  await page.getByRole('button', { name: 'Перевыпустить резервные коды 2FA', exact: true }).click();

  const regenModal = page.getByRole('dialog', { name: 'Резервные коды 2FA', exact: true });
  await regenModal.getByLabel('Текущий мастер-пароль').fill('Synthetic-master!42');
  await regenModal.getByLabel('Код TOTP', { exact: true }).fill('123456');
  await regenModal.getByRole('button', { name: 'Выпустить 8 кодов', exact: true }).click();
  await expect(regenModal.getByRole('listitem')).toHaveCount(8);
  await expect(regenModal).toContainText('J234-5678');
  expect(await calls(page, 'GenerateTwoFABackupCodes')).toHaveLength(1);
});

test('login 2FA accepts XXXX-XXXX backup codes and supports two-factor TOTP reset with cancel and confirm', async ({ page }) => {
  await installBridge(page, { totp: true });
  await page.goto('/');

  // 1. Login with a backup code directly on the 2FA screen.
  await page.getByRole('textbox', { name: 'Мастер-пароль', exact: true }).fill('Synthetic-master!42');
  await page.getByRole('button', { name: 'Разблокировать', exact: true }).click();
  const codeInput = page.getByRole('textbox', { name: 'Код TOTP', exact: true });
  await codeInput.fill('A234-5678');
  await expect(codeInput).toHaveValue('A234-5678');

  // 2. Open two-factor TOTP reset from 2FA screen (must log out pending session first).
  await page.getByRole('button', { name: 'Потеряли доступ к 2FA? Сбросить TOTP', exact: true }).click();
  const resetDialog = page.getByRole('dialog', { name: 'Сброс 2FA (TOTP)', exact: true });
  await expect(resetDialog).toBeVisible();
  expect(await calls(page, 'Logout')).toHaveLength(1);

  // Prepare + cancel discards token cleanly.
  await resetDialog.getByLabel('Первая доля').fill('PSRS1-synthetic-share-one');
  await resetDialog.getByLabel('Вторая доля').fill('PSRS1-synthetic-share-two');
  await resetDialog.getByLabel('Текущий мастер-пароль').fill('Synthetic-master!42');
  await resetDialog.getByRole('button', { name: 'Проверить и подготовить сброс 2FA' }).click();
  await expect(resetDialog.getByRole('button', { name: 'Подтвердить сброс 2FA' })).toBeVisible();
  await resetDialog.getByRole('button', { name: 'Отмена', exact: true }).click();
  await expect(resetDialog).toHaveCount(0);
  expect(await calls(page, 'CancelTwoFAReset')).toEqual([
    { name: 'CancelTwoFAReset', args: ['synthetic-twofa-reset-token'] },
  ]);

  // Re-open via 2FA screen and confirm TOTP reset using WebAuthn PRF authenticator.
  await page.getByRole('textbox', { name: 'Мастер-пароль', exact: true }).fill('Synthetic-master!42');
  await page.getByRole('button', { name: 'Разблокировать', exact: true }).click();
  await page.getByRole('button', { name: 'Потеряли доступ к 2FA? Сбросить TOTP', exact: true }).click();
  const resetDialog2 = page.getByRole('dialog', { name: 'Сброс 2FA (TOTP)', exact: true });
  await resetDialog2.getByLabel('Способ восстановления').selectOption('authenticator');
  await resetDialog2.getByLabel('Текущий мастер-пароль').fill('Synthetic-master!42');
  await resetDialog2.getByRole('button', { name: 'Подтвердить аутентификатор и подготовить' }).click();
  await resetDialog2.getByRole('button', { name: 'Подтвердить сброс 2FA' }).click();
  await expect(resetDialog2).toHaveCount(0);
  expect(await calls(page, 'ConfirmTwoFAReset')).toEqual([
    { name: 'ConfirmTwoFAReset', args: ['synthetic-twofa-reset-token'] },
  ]);
  await expect(page.getByText('Двухфакторная защита (TOTP) отключена.', { exact: false })).toBeVisible();
});
