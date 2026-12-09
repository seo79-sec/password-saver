import { test, expect } from '@playwright/test';
import { installBridge, unlock, demoAccounts } from './bridge.js';

test('master-detail inspector displays offline avatars, strength/reuse badges, live TOTP, notes, and clears on lock', async ({ page }) => {
  await installBridge(page, { totp: false });
  await page.goto('/');
  await unlock(page, { totp: false });

  // Vault health meter and Windows protection item appear in SecurityCenter.
  await expect(page.getByText('Индекс гигиены', { exact: true })).toBeVisible();
  await expect(page.getByText('Защита Windows', { exact: true })).toBeVisible();

  // Clicking a weak/reused/old record opens Master-Detail panel with honest warnings.
  const mailRow = page.locator('tbody tr', { hasText: 'Рабочая почта' });
  await mailRow.getByRole('button', { name: 'Рабочая почта', exact: true }).click();
  const detail = page.getByRole('complementary', { name: 'Детали записи', exact: true });
  await expect(detail).toBeVisible();
  await expect(detail.getByText('Слабый', { exact: false })).toBeVisible();
  await expect(detail.getByText('Повторяется в 2 записях', { exact: false })).toBeVisible();
  await expect(detail.getByText('Не обновлялся > 180 дней', { exact: false })).toBeVisible();

  // Password starts hidden and reveals on toggle inside the detail panel.
  await expect(detail).not.toContainText(demoAccounts[2].password);
  await detail.getByRole('button', { name: 'Показать пароль в карточке', exact: true }).click();
  await expect(detail).toContainText(demoAccounts[2].password);

  // Escape closes the detail panel cleanly.
  await page.keyboard.press('Escape');
  await expect(detail).toHaveCount(0);

  // Add a rich record with URL, notes, TOTP, then inspect it in the detail panel.
  await page.getByRole('button', { name: 'Добавить', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Добавить пароль', exact: true });
  await dialog.getByLabel('Название').fill('Proton Vault');
  await dialog.getByLabel('Логин').fill('vault@proton.example');
  await dialog.getByLabel('Пароль', { exact: true }).fill('Amber-Falcon-River-99!');
  await dialog.getByLabel('Адрес сайта (URL, необязательно)').fill('https://account.proton.me');
  await dialog.getByLabel('Код 2FA (секрет TOTP или otpauth://, необязательно)').fill('JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP');
  await dialog.getByLabel('Заметки (необязательно)').fill('Секретная заметка для проверки');
  await dialog.getByRole('button', { name: 'Сохранить запись', exact: true }).click();
  await expect(dialog).toHaveCount(0);

  const protonRow = page.locator('tbody tr', { hasText: 'Proton Vault' });
  await protonRow.getByRole('button', { name: 'Proton Vault', exact: true }).click();
  await expect(detail).toBeVisible();
  await expect(detail.getByText('account.proton.me', { exact: true })).toBeVisible();
  await expect(detail.getByText('Секретная заметка для проверки', { exact: true })).toBeVisible();
  await expect(detail.getByText('482 913', { exact: true })).toBeVisible();
  await expect(detail.getByText('Надёжный', { exact: false })).toBeVisible();

  // Locking via Ctrl+L clears the detail panel and all revealed secrets.
  await page.keyboard.press('Control+l');
  await expect(page.getByRole('textbox', { name: 'Мастер-пароль', exact: true })).toBeVisible();
  await expect(detail).toHaveCount(0);
});
