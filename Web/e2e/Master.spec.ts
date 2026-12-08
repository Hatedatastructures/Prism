import { expect, test } from '@playwright/test';
import { ExpectAccountIdentity } from './Present';

test('账户目录保留选择、详情和撤销确认', async ({ page }, info) => {
    await page.goto('/accounts?source=demo');
    const Directory = page.getByRole('list', { name: '账户列表' });
    await expect(Directory).toBeVisible();
    await Directory.getByRole('button', { name: /blue-hour/ }).click();
    await expect(page).toHaveURL(/account=acct-blue-hour/);
    const Inspector = page.getByRole('region', { name: '账户详情', exact: true });
    await expect(Inspector.getByRole('heading', { name: 'blue-hour', exact: true })).toBeVisible();
    await ExpectAccountIdentity(Inspector, 'acct-blue-hour', '42');
    await expect(page.getByText('累计上行', { exact: true })).toBeVisible();
    const Manage = Inspector.getByRole('button', { name: '管理账户', exact: true });
    await Manage.press('Enter');
    await page.getByRole('menuitem', { name: '撤销账户', exact: true }).press('Enter');
    const Confirm = page.getByRole('dialog', { name: /撤销 blue-hour/ });
    await expect(Confirm).toBeVisible();
    const Cancel = Confirm.getByRole('button', { name: '取消', exact: true });
    await expect(Cancel).toBeFocused();
    await Cancel.click();
    await expect(Manage).toBeFocused();
    if (info.project.use.viewport && info.project.use.viewport.width < 768) {
        await page.getByRole('button', { name: '返回账户目录' }).click();
        await expect(Directory).toBeVisible();
    }
});

test('Worker 选择保持完整实例身份和操作确认', async ({ page }) => {
    await page.goto('/workers?source=demo');
    if ((page.viewportSize()?.width ?? 0) >= 768) {
        await expect(page.getByRole('columnheader', { name: '命令失败', exact: true })).toBeVisible();
    } else {
        const Worker = page
            .getByRole('list', { name: 'Worker 列表', exact: true })
            .getByRole('listitem')
            .first();
        await Worker.locator('summary').click();
        await expect(Worker.getByText('命令失败', { exact: true })).toBeVisible();
    }
    await page.getByRole('button', { name: /worker-02/ }).click();
    await expect(page).toHaveURL(/worker=worker-02/);
    await page.getByRole('button', { name: '查看 Worker 实例身份' }).click();
    await expect(
        page.getByText('Process PRISM-DEMO-01 · Generation 42 · Worker worker-02', { exact: true }),
    ).toBeVisible();
    await page.keyboard.press('Escape');
    await page.getByRole('button', { name: '排空 Worker' }).click();
    await expect(page.getByRole('dialog')).toContainText(
        'Process PRISM-DEMO-01 · Generation 42 · Worker worker-02',
    );
    await page.getByRole('button', { name: '取消', exact: true }).click();
});

test('入口、协议、用户组和 Session 展示选中对象的真实范围', async ({ page }) => {
    await page.goto('/ingresses?source=demo');
    if ((page.viewportSize()?.width ?? 0) >= 768) {
        await expect(page.getByRole('columnheader', { name: '配置监听' })).toBeVisible();
        await expect(page.getByRole('columnheader', { name: '实际绑定' })).toBeVisible();
    } else {
        const Entry = page
            .getByRole('list', { name: '代理入口记录', exact: true })
            .getByRole('listitem')
            .first();
        await expect(Entry.getByText('配置监听地址', { exact: true })).toBeVisible();
        await expect(Entry.getByText('实际绑定地址', { exact: true })).toBeVisible();
    }
    await page.getByRole('button', { name: /UDP/ }).click();
    await expect(page.getByText('udp-main', { exact: true }).last()).toBeVisible();

    await page.goto('/protocols?source=demo');
    await page.getByRole('button', { name: /VLESS/ }).click();
    const ProtocolDetails = page.getByRole('region', { name: 'VLESS 协议详情', exact: true });
    await expect(ProtocolDetails).toContainText('TCP Session 可关联；QUIC admission 未关联');
    await expect(ProtocolDetails.getByRole('link', { name: '查看关联连接', exact: true })).toBeVisible();

    await page.goto('/user-groups?source=demo');
    await page.getByRole('button', { name: /标准用户/ }).click();
    await expect(page.getByText('Group ID · group-standard')).toBeVisible();

    await page.goto('/sessions?source=demo');
    await expect(page.getByRole('searchbox', { name: '搜索 Session' })).toBeVisible();
    await page.getByRole('button', { name: 'session-1002', exact: true }).click();
    await expect(page.getByText('session-1002', { exact: true }).last()).toBeVisible();
    await expect(page.getByLabel('连接路径')).toContainText('192.0.2.41:8443');
});
