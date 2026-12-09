import { test, expect } from '@playwright/test';
import { installBridge, unlock } from './bridge.js';

function calls(page, name) {
  return page.evaluate(name => window.mock.calls.filter(call => call.name === name), name);
}

test('active v3 workspace enrolls Paper Key + QR from Recovery Readiness card and updates status', async ({ page }) => {
  await installBridge(page, {
    totp: true,
    vault: { v3WorkspacePresent: true },
    devices: { state: 'ready', role: 'owner', peers: [], conflicts: [] },
  });
  await page.goto('/');
  await unlock(page, { totp: true });

  await page.getByRole('navigation').getByRole('button', { name: 'Безопасность', exact: true }).click();
  const card = page.getByRole('region', { name: 'Надёжность восстановления' });
  await expect(card).toContainText('Ключ восстановления рабочей копии v3');
  await expect(card).toContainText('Низкая');

  await card.getByRole('button', { name: 'Бумажный ключ v3 (Paper Key + QR)', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Ключ восстановления', exact: true });
  await expect(dialog.getByLabel('Действие')).toHaveValue('paper-key');
  await dialog.getByLabel('Текущий мастер-пароль').fill('Synthetic-master!42');
  await dialog.getByLabel('Код TOTP', { exact: true }).fill('123456');
  await dialog.getByRole('button', { name: 'Выпустить Paper Key + QR', exact: true }).click();

  await expect(dialog.getByText('V3P2-8K9M', { exact: false })).toBeVisible();
  await expect(dialog.getByLabel('Бумажный ключ восстановления (Paper Key)')).toHaveValue('PSRK1-synthetic-v3-paper-key');
  expect(await calls(page, 'CreateV3RecoveryPaperKeyKit')).toHaveLength(1);

  await dialog.getByRole('button', { name: 'Готово', exact: true }).click();
  await expect(card).toContainText('Высокая');
  await expect(card.getByRole('button', { name: 'Проверить ключ/доли v3', exact: true })).toBeVisible();
});

test('locked v3 workspace uses v3 recovery endpoints with separate confirm and cancel', async ({ page }) => {
  await installBridge(page, {
    totp: true,
    vault: { v3WorkspacePresent: true },
  });
  await page.goto('/');

  await page.getByRole('button', { name: 'Забыли мастер-пароль? Восстановить по ключу', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Восстановление по ключу', exact: true });
  await expect(dialog).toContainText('Обнаружена рабочая копия v3');
  await expect(dialog.getByRole('checkbox', { name: /Использовать .bak/ })).toHaveCount(0);

  // Prepare + cancel uses CancelV3RecoveryReset.
  await dialog.getByLabel('Сохранённый ключ восстановления').fill('PSRK1-synthetic-v3-paper-key');
  await dialog.getByLabel('Новый мастер-пароль', { exact: true }).fill('Synthetic-new-v3-pass!42');
  await dialog.getByLabel('Повторите новый мастер-пароль', { exact: true }).fill('Synthetic-new-v3-pass!42');
  await dialog.getByLabel('Код TOTP выбранной версии, если он включён').fill('123456');
  await dialog.getByRole('button', { name: 'Проверить и подготовить', exact: true }).click();
  await expect(dialog.getByRole('button', { name: 'Подтвердить смену пароля', exact: true })).toBeVisible();
  await dialog.getByRole('button', { name: 'Отмена', exact: true }).click();
  expect(await calls(page, 'CancelV3RecoveryReset')).toEqual([
    { name: 'CancelV3RecoveryReset', args: ['synthetic-v3-reset-token'] },
  ]);

  // Re-open with 2-of-3 shares and confirm v3 reset.
  await page.getByRole('button', { name: 'Забыли мастер-пароль? Восстановить по ключу', exact: true }).click();
  const dialog2 = page.getByRole('dialog', { name: 'Восстановление по ключу', exact: true });
  await dialog2.getByLabel('Способ восстановления').selectOption('shares');
  await dialog2.getByLabel('Первая доля').fill('PSRS1-v3-share-one');
  await dialog2.getByLabel('Вторая доля').fill('PSRS1-v3-share-two');
  await dialog2.getByLabel('Новый мастер-пароль', { exact: true }).fill('Synthetic-new-v3-pass!42');
  await dialog2.getByLabel('Повторите новый мастер-пароль', { exact: true }).fill('Synthetic-new-v3-pass!42');
  await dialog2.getByLabel('Код TOTP выбранной версии, если он включён').fill('A234-5678');
  await dialog2.getByRole('button', { name: 'Проверить и подготовить', exact: true }).click();
  await dialog2.getByRole('button', { name: 'Подтвердить смену пароля', exact: true }).click();
  await expect(dialog2).toHaveCount(0);
  expect(await calls(page, 'PrepareV3RecoverySharesReset')).toHaveLength(1);
  expect(await calls(page, 'ConfirmV3RecoveryReset')).toEqual([
    { name: 'ConfirmV3RecoveryReset', args: ['synthetic-v3-reset-token'] },
  ]);
});
