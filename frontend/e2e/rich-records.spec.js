import { test, expect } from '@playwright/test';
import { installBridge, unlock } from './bridge.js';

test('rich record editor supports URL, notes, favorite, live TOTP code, passphrase generator, password history, and hotkeys', async ({ page }) => {
  await installBridge(page, { totp: false });
  await page.goto('/');
  await unlock(page, { totp: false });

  // Ctrl+N opens Add Password modal.
  await page.keyboard.press('Control+n');
  const dialog = page.getByRole('dialog', { name: 'Добавить пароль', exact: true });
  await expect(dialog).toBeVisible();

  await dialog.getByLabel('Название').fill('Proton Mail');
  await dialog.getByLabel('Логин').fill('user@proton.example');
  await dialog.getByLabel('Адрес сайта (URL, необязательно)').fill('https://mail.proton.me');
  await dialog.getByLabel('Код 2FA (секрет TOTP или otpauth://, необязательно)').fill('JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP');
  await dialog.getByLabel('Заметки (необязательно)').fill('Резервная почта для работы');
  await dialog.getByLabel('В избранное').check();

  // Generate passphrase inside generator.
  await dialog.getByText('Генератор паролей').click();
  await dialog.getByRole('tab', { name: 'Парольная фраза', exact: true }).click();
  await dialog.getByRole('button', { name: 'Сгенерировать фразу', exact: true }).click();
  await expect(dialog.getByText('Стойкость:', { exact: false })).toBeVisible();

  await dialog.getByRole('button', { name: 'Сохранить запись', exact: true }).click();
  await expect(dialog).toHaveCount(0);

  // Record appears with domain, favorite filter, and live TOTP toggle.
  await expect(page.getByText('mail.proton.me', { exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: /Избранное/ })).toBeVisible();

  // Show live 2FA code in row.
  await page.getByRole('button', { name: 'Показать код 2FA', exact: true }).click();
  await expect(page.getByText('482 913', { exact: true })).toBeVisible();

  // Edit password to record password history.
  const protonRow = page.locator('tbody tr', { hasText: 'Proton Mail' });
  await protonRow.getByLabel('Действия с записью').click();
  await protonRow.getByRole('button', { name: 'Редактировать', exact: true }).click();
  const editDialog = page.getByRole('dialog', { name: 'Редактировать запись', exact: true });
  await editDialog.getByLabel('Пароль', { exact: true }).fill('New-Strong-Pass!99');
  await editDialog.getByRole('button', { name: 'Сохранить запись', exact: true }).click();

  // Re-open edit dialog and verify Password History (1) is present.
  await protonRow.getByLabel('Действия с записью').click();
  await protonRow.getByRole('button', { name: 'Редактировать', exact: true }).click();
  const editDialog2 = page.getByRole('dialog', { name: 'Редактировать запись', exact: true });
  await expect(editDialog2.getByText('История паролей (1)', { exact: false })).toBeVisible();
  await editDialog2.getByRole('button', { name: 'Отмена', exact: true }).click();

  // Ctrl+F focuses search input; Ctrl+L locks vault immediately.
  await page.keyboard.press('Control+f');
  await expect(page.locator('#vault-search-input')).toBeFocused();
  await page.keyboard.press('Control+l');
  await expect(page.getByRole('textbox', { name: 'Мастер-пароль', exact: true })).toBeVisible();
});
