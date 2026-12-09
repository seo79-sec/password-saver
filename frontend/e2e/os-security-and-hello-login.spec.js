import { test, expect } from '@playwright/test';
import { installBridge } from './bridge.js';

test('Windows Hello daily login unlocks v2 without password and still enforces 2FA when enabled', async ({ page }) => {
  await installBridge(page, {
    totp: true,
    vault: {
      authRecoveryConfigured: true,
      authRecoveryLabel: 'Windows Hello',
      v3WorkspacePresent: false,
    },
  });
  await page.goto('/');

  const helloButton = page.getByRole('button', { name: 'Войти через Windows Hello', exact: true });
  await expect(helloButton).toBeVisible();
  await helloButton.click();

  // 2FA MUST still be enforced even after Windows Hello assertion succeeds.
  await expect(page.getByText('Включена двухфакторная защита')).toBeVisible();
  await page.getByRole('textbox', { name: 'Код TOTP', exact: true }).fill('123456');
  await page.getByRole('button', { name: 'Подтвердить код', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Мои пароли', exact: true })).toBeVisible();

  const calls = await page.evaluate(() => window.mock.calls.map(c => c.name));
  expect(calls).toContain('LoginV2WithAuth');
  expect(calls).toContain('Verify2FA');
});

test('Windows OS security toggles in Settings update screen-capture and OS-lock preferences', async ({ page }) => {
  await installBridge(page, {
    totp: false,
    vault: {
      authRecoveryConfigured: true,
      authRecoveryLabel: 'YubiKey 5C',
      v3WorkspacePresent: false,
    },
    osSecurity: {
      supported: true,
      screenCaptureProtected: true,
      lockOnOSLock: true,
      secureClipboardNative: true,
    },
  });
  await page.goto('/');

  await page.getByRole('button', { name: 'Войти через YubiKey 5C', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Мои пароли', exact: true })).toBeVisible();

  // Native secure clipboard path should be called when secureClipboardNative is true.
  await page.getByRole('button', { name: /Копировать пароль/i }).first().click();
  const nativeClip = await page.evaluate(() => window.mock.lastNativeClipboard);
  expect(nativeClip?.value).toBeTruthy();

  await page.getByRole('button', { name: 'Настройки', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Защита среды Windows', exact: true })).toBeVisible();

  const screenToggle = page.getByRole('checkbox', { name: /Защита окна от захвата экрана/i });
  const osLockToggle = page.getByRole('checkbox', { name: /Автоблокировка при блокировке экрана/i });
  const trayToggle = page.getByRole('checkbox', { name: /Сворачивать в системный трей Windows/i });
  const minLockToggle = page.getByRole('checkbox', { name: /Блокировать хранилище при сворачивании окна/i });
  await expect(screenToggle).toBeChecked();
  await expect(osLockToggle).toBeChecked();
  await expect(trayToggle).not.toBeChecked();
  await expect(minLockToggle).not.toBeChecked();

  await screenToggle.uncheck();
  await expect(screenToggle).not.toBeChecked();

  await osLockToggle.uncheck();
  await expect(osLockToggle).not.toBeChecked();

  await trayToggle.check();
  await expect(trayToggle).toBeChecked();

  await minLockToggle.check();
  await expect(minLockToggle).toBeChecked();

  const osState = await page.evaluate(() => window.mock.osSecurity);
  expect(osState.screenCaptureProtected).toBe(false);
  expect(osState.lockOnOSLock).toBe(false);
  expect(osState.minimizeToTray).toBe(true);
  expect(osState.lockOnMinimize).toBe(true);
});
