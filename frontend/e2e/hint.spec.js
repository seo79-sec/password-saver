import { test, expect } from '@playwright/test';
import { installBridge } from './bridge.js';

async function unlock(page, { totp = false, vault = {} } = {}) {
  await installBridge(page, { totp, vault });
  await page.goto('/');
  await page.getByPlaceholder('Введите мастер-пароль').fill('Synthetic-Master-Pass!42');
  await page.getByRole('button', { name: 'Разблокировать' }).click();
  if (totp) {
    await page.getByPlaceholder('Введите 6-значный код TOTP').fill('123456');
    await page.getByRole('button', { name: 'Подтвердить код' }).click();
  }
  await expect(page.getByRole('heading', { name: 'Мои пароли' })).toBeVisible();
}

test('login screen stays completely ordinary when no master password hint is configured', async ({ page }) => {
  await installBridge(page, { totp: false });
  await page.goto('/');
  await expect(page.getByPlaceholder('Введите мастер-пароль')).toBeVisible();
  await expect(page.getByRole('note', { name: 'Подсказка к мастер-паролю' })).toHaveCount(0);
});

test('vault creation supports separate personal memo and login-visible hint with explicit warning', async ({ page }) => {
  // 1. Separate memo mode: does NOT write login hint, calls ordinary CreateV2Vault
  await installBridge(page, { totp: false, vault: { state: 'uninitialized', v2ContainerPresent: false, v2BackupPresent: false } });
  await page.goto('/');
  await page.getByLabel('Создать отдельное пустое хранилище; перенос сейчас не требуется').check();
  await page.getByPlaceholder('Новый мастер-пароль (от 12 символов)').fill('Synthetic-New-Vault-2026!');
  await page.getByPlaceholder('Повторите мастер-пароль').fill('Synthetic-New-Vault-2026!');
  await page.getByRole('button', { name: 'Настроить подсказку к мастер-паролю', exact: true }).click();
  await page.getByLabel('Тема мнемоники').selectOption('nature');
  await page.getByRole('button', { name: 'Предложить фразу', exact: true }).click();
  await expect(page.getByLabel(/Текст подсказки/)).toHaveValue('Сосновый берег после утреннего дождя');
  await page.getByLabel('Подтверждаю окончательный текст подсказки').check();
  await page.getByRole('button', { name: 'Подтвердить личную памятку', exact: true }).click();
  await expect(page.getByText('не сохраняется на экране входа')).toBeVisible();
  await page.getByRole('button', { name: 'Создать хранилище v2', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Мои пароли' })).toBeVisible();
  await page.getByRole('button', { name: 'Заблокировать', exact: true }).click();
  await expect(page.getByRole('note', { name: 'Подсказка к мастер-паролю' })).toHaveCount(0);

  // 2. Login-visible mode: requires explicit exposure acknowledgment checkbox, then shows on login screen
  await installBridge(page, { totp: false, vault: { state: 'uninitialized', v2ContainerPresent: false, v2BackupPresent: false } });
  await page.goto('/');
  await page.getByLabel('Создать отдельное пустое хранилище; перенос сейчас не требуется').check();
  await page.getByPlaceholder('Новый мастер-пароль (от 12 символов)').fill('Synthetic-New-Vault-2026!');
  await page.getByPlaceholder('Повторите мастер-пароль').fill('Synthetic-New-Vault-2026!');
  await page.getByRole('button', { name: 'Настроить подсказку к мастер-паролю', exact: true }).click();
  await page.getByLabel('Тема мнемоники').selectOption('travel');
  await page.getByRole('button', { name: 'Предложить фразу', exact: true }).click();
  await page.getByLabel(/Показывать нейтральную подсказку на экране входа/).check();
  await expect(page.getByText('откроет окно входа PasswordSaver на этом компьютере')).toBeVisible();
  const applyBtn = page.getByRole('button', { name: 'Применить для нового хранилища', exact: true });
  await expect(applyBtn).toBeDisabled();
  await page.getByLabel('Понимаю, что подсказку увидит любой, кто откроет окно входа на этом компьютере').check();
  await page.getByLabel('Подтверждаю окончательный текст подсказки').check();
  await expect(applyBtn).toBeEnabled();
  await applyBtn.click();
  await page.getByRole('button', { name: 'Создать хранилище v2', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Мои пароли' })).toBeVisible();
  await page.getByRole('button', { name: 'Заблокировать', exact: true }).click();
  const hintBox = page.getByRole('note', { name: 'Подсказка к мастер-паролю' });
  await expect(hintBox).toBeVisible();
  await expect(hintBox).toContainText('Старый маяк на каменистом мысе');
});

test('settings edit/cancel/delete, plain-text HTML safety, and password change hint update', async ({ page }) => {
  await unlock(page, { totp: false });
  await page.getByRole('button', { name: 'Настройки' }).click();
  await page.getByRole('button', { name: 'Настроить подсказку к мастер-паролю', exact: true }).click();

  // Cancel must not save anything
  await page.getByLabel(/Текст подсказки/).fill('Временный текст до отмены');
  await page.getByRole('button', { name: 'Отмена', exact: true }).click();
  await expect(page.getByText('Подсказка на экране входа не включена')).toBeVisible();

  // Save custom text containing HTML tags -> must render strictly as escaped plain text!
  const htmlLikeHint = '<img src=x onerror=alert(1)><b>Сосновый берег</b>';
  await page.getByRole('button', { name: 'Настроить подсказку к мастер-паролю', exact: true }).click();
  await page.getByLabel(/Текст подсказки/).fill(htmlLikeHint);
  await page.getByLabel(/Показывать нейтральную подсказку на экране входа/).check();
  await page.getByLabel('Понимаю, что подсказку увидит любой, кто откроет окно входа на этом компьютере').check();
  await page.getByLabel('Подтверждаю окончательный текст подсказки').check();
  await page.getByLabel('Текущий мастер-пароль').fill('Synthetic-Master-Pass!42');
  await page.getByRole('button', { name: 'Сохранить подсказку', exact: true }).click();
  await expect(page.getByText(htmlLikeHint, { exact: true })).toBeVisible();

  // Lock and confirm literal plain text on login screen with ZERO injected DOM elements
  await page.getByRole('button', { name: 'Заблокировать', exact: true }).click();
  const hintNote = page.getByRole('note', { name: 'Подсказка к мастер-паролю' });
  await expect(hintNote).toContainText(htmlLikeHint);
  await expect(hintNote.locator('img')).toHaveCount(0);
  await expect(hintNote.locator('b')).toHaveCount(0);

  // Unlock -> Password change offers deleting old hint or setting a new one
  await page.getByPlaceholder('Введите мастер-пароль').fill('Synthetic-Master-Pass!42');
  await page.getByRole('button', { name: 'Разблокировать' }).click();
  await page.getByRole('button', { name: 'Настройки' }).click();
  await page.getByRole('button', { name: 'Изменить мастер-пароль', exact: true }).click();
  await page.getByLabel('Текущий мастер-пароль', { exact: true }).fill('Synthetic-Master-Pass!42');
  await page.getByLabel('Новый мастер-пароль', { exact: true }).fill('Synthetic-Updated-Pass!99');
  await page.getByLabel('Повтор нового мастер-пароля', { exact: true }).fill('Synthetic-Updated-Pass!99');
  await page.getByLabel('Действие для подсказки').selectOption('set');
  await page.getByRole('button', { name: 'Предложить фразу', exact: true }).click();
  await page.getByLabel('Подтверждаю окончательный текст новой подсказки').check();
  await page.getByLabel('Понимаю, что подсказка будет видна на экране входа этого компьютера').check();
  await page.getByRole('button', { name: 'Сменить пароль', exact: true }).click();
  await expect(page.getByRole('note', { name: 'Подсказка к мастер-паролю' })).toContainText('Каменный мост через тихую реку');

  // Unlock and delete hint -> returns login screen to ordinary state
  await page.getByPlaceholder('Введите мастер-пароль').fill('Synthetic-Updated-Pass!99');
  await page.getByRole('button', { name: 'Разблокировать' }).click();
  await page.getByRole('button', { name: 'Настройки' }).click();
  await page.getByRole('button', { name: 'Настроить подсказку к мастер-паролю', exact: true }).click();
  await page.getByLabel('Текущий мастер-пароль').fill('Synthetic-Updated-Pass!99');
  await page.getByRole('button', { name: 'Удалить подсказку', exact: true }).click();
  await expect(page.getByText('Подсказка на экране входа не включена')).toBeVisible();
  await page.getByRole('button', { name: 'Заблокировать', exact: true }).click();
  await expect(page.getByRole('note', { name: 'Подсказка к мастер-паролю' })).toHaveCount(0);
});
