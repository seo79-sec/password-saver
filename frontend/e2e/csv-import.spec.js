import { test, expect } from '@playwright/test';
import { installBridge, unlock } from './bridge.js';

function calls(page, name) {
  return page.evaluate(name => window.mock.calls.filter(call => call.name === name), name);
}

test('CSV import previews browser export, skips duplicates by default, cancels cleanly, and imports selected records', async ({ page }) => {
  await installBridge(page, { totp: false });
  await page.goto('/');
  await unlock(page, { totp: false });

  await page.getByRole('navigation').getByRole('button', { name: 'Хранилища', exact: true }).click();
  await page.getByRole('button', { name: 'Импорт из браузера (CSV)', exact: true }).click();

  const dialog = page.getByRole('dialog', { name: 'Импорт паролей из браузера (CSV)', exact: true });
  await dialog.getByRole('button', { name: 'Выбрать CSV-файл', exact: true }).click();

  await expect(dialog).toContainText('Chrome / Edge CSV');
  await expect(dialog).toContainText('Дубликатов: 1');
  await expect(dialog).toContainText('Конфликтов пароля: 1');
  // Duplicate is unchecked by default -> 2 of 3 selected initially.
  await expect(dialog.getByRole('button', { name: 'Импортировать выбранные (2)', exact: true })).toBeVisible();

  // Cancel discards staged CSV token cleanly.
  await dialog.getByRole('button', { name: 'Отмена', exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(await calls(page, 'CancelCSVImport')).toEqual([
    { name: 'CancelCSVImport', args: ['synthetic-csv-token'] },
  ]);

  // Re-open, select only new (1 record: Cloudflare), and confirm.
  await page.getByRole('button', { name: 'Импорт из браузера (CSV)', exact: true }).click();
  const dialog2 = page.getByRole('dialog', { name: 'Импорт паролей из браузера (CSV)', exact: true });
  await dialog2.getByRole('button', { name: 'Выбрать CSV-файл', exact: true }).click();
  await dialog2.getByRole('button', { name: 'Только новые', exact: true }).click();
  await dialog2.getByRole('button', { name: 'Импортировать выбранные (1)', exact: true }).click();
  await expect(dialog2).toHaveCount(0);
  expect(await calls(page, 'ConfirmCSVImport')).toEqual([
    { name: 'ConfirmCSVImport', args: ['synthetic-csv-token', [2]] },
  ]);

  // Imported record is immediately visible in Мои пароли.
  await page.getByRole('navigation').getByRole('button', { name: 'Мои пароли', exact: true }).click();
  await expect(page.getByText('Cloudflare', { exact: true })).toBeVisible();
});
