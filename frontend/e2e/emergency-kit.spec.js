import { test, expect } from '@playwright/test';
import { installBridge, unlock } from './bridge.js';

function calls(page, name) {
  return page.evaluate(name => window.mock.calls.filter(call => call.name === name), name);
}

test('Recovery Readiness card reflects real state, issues printable Paper Key with QR, and updates score', async ({ page }) => {
  await installBridge(page, { totp: true, recoveryKeyConfigured: false });
  await page.goto('/');
  await unlock(page, { totp: true });

  await page.getByRole('navigation').getByRole('button', { name: 'Безопасность', exact: true }).click();
  const card = page.getByRole('region', { name: 'Надёжность восстановления' });
  await expect(card).toBeVisible();
  await expect(card).toContainText('Низкая');
  await expect(card).toContainText('Не настроено');

  // Launch Paper Key + QR directly from Readiness card.
  await card.getByRole('button', { name: 'Бумажный ключ (Paper Key + QR)', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Ключ восстановления', exact: true });
  await expect(dialog.getByLabel('Действие')).toHaveValue('paper-key');
  await dialog.getByLabel('Текущий мастер-пароль').fill('Synthetic-master!42');
  await dialog.getByLabel('Код TOTP', { exact: true }).fill('123456');
  await dialog.getByRole('button', { name: 'Выпустить Paper Key + QR', exact: true }).click();

  await expect(dialog.getByText('P7K2-9M4Q', { exact: false })).toBeVisible();
  await expect(dialog.getByAltText('QR-код бумажного ключа восстановления')).toBeVisible();
  await expect(dialog.getByLabel('Бумажный ключ восстановления (Paper Key)')).toHaveValue('PSRK1-synthetic-paper-key-qr');
  await expect(dialog.getByRole('button', { name: 'Распечатать экстренный лист', exact: true })).toBeVisible();
  expect(await calls(page, 'CreatePaperKeyKit')).toHaveLength(1);

  await dialog.getByRole('button', { name: 'Готово', exact: true }).click();
  await expect(dialog).toHaveCount(0);

  // Readiness card refreshes automatically to High (80/100) and exposes dry-run Verify button.
  await expect(card).toContainText('Высокая');
  await expect(card).toContainText('Настроено');
  await card.getByRole('button', { name: 'Проверить ключ/доли', exact: true }).click();
  const verifyDialog = page.getByRole('dialog', { name: 'Ключ восстановления', exact: true });
  await expect(verifyDialog.getByLabel('Действие')).toHaveValue('verify');
});

test('3 Shamir Share Cards with individual QR codes are shown once and wiped on close', async ({ page }) => {
  await installBridge(page, { totp: true });
  await page.goto('/');
  await unlock(page, { totp: true });

  await page.getByRole('navigation').getByRole('button', { name: 'Безопасность', exact: true }).click();
  const card = page.getByRole('region', { name: 'Надёжность восстановления' });
  await card.getByRole('button', { name: 'Три доли с QR', exact: true }).click();

  const dialog = page.getByRole('dialog', { name: 'Ключ восстановления', exact: true });
  await expect(dialog.getByLabel('Действие')).toHaveValue('shares-kit');
  await dialog.getByLabel('Текущий мастер-пароль').fill('Synthetic-master!42');
  await dialog.getByLabel('Код TOTP', { exact: true }).fill('123456');
  await dialog.getByRole('button', { name: 'Выпустить три доли с QR', exact: true }).click();

  await expect(dialog.getByText('ID комплекта: S4R8-2W9N', { exact: false })).toBeVisible();
  await expect(dialog.getByAltText('QR-код доли 1 из 3')).toBeVisible();
  await expect(dialog.getByAltText('QR-код доли 2 из 3')).toBeVisible();
  await expect(dialog.getByAltText('QR-код доли 3 из 3')).toBeVisible();
  await expect(dialog.getByLabel('Текст доли 1 из 3')).toHaveValue('PSRS1-synthetic-share-one');
  expect(await calls(page, 'CreateRecoverySharesKit')).toHaveLength(1);

  await dialog.getByRole('button', { name: 'Готово', exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.locator('.emergency-print-sheet')).toHaveCount(0);
});
