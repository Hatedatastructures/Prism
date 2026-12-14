import { Records } from './Present';
import { expect, test } from '@playwright/test';

test('各工作区在当前宽度下无整页横向溢出', async ({ page }) => {
    const Errors: string[] = [];
    page.on('pageerror', Error => Errors.push(Error.message));
    for (const Path of [
        '/',
        '/workers',
        '/accounts',
        '/user-groups',
        '/sessions',
        '/events',
        '/ingresses',
        '/protocols',
        '/resources',
        '/configuration',
        '/operations',
    ]) {
        await page.goto(`${Path}?source=demo`);
        await expect(page.locator('#main-content h1')).toBeVisible();
        const Overflow = await page.evaluate(
            () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
        );
        expect(Overflow, `${Path} 整页横向溢出`).toBeLessThanOrEqual(1);
    }
    expect(Errors).toEqual([]);
});

test('连接清单和独立详情各自使用同样的工作宽度', async ({ page }) => {
    const Width = page.viewportSize()!.width;
    await page.goto('/sessions?source=demo&view=analysis');
    await expect(page.getByRole('heading', { name: '连接', exact: true })).toBeVisible();
    const SessionTable = Records(page, 'Session 列表');
    const Directory = page.getByRole('region', { name: 'Session 连接列表', exact: true });
    const TotalUpload = SessionTable.getByRole('columnheader', { name: '累计上行', exact: true, includeHidden: true });
    await expect(Directory).toBeVisible();
    const Ranking = page.getByRole('region', { name: '连接传输量排行', exact: true });
    const Distribution = page.getByRole('region', { name: '协议分布', exact: true });
    await expect(Ranking).toBeVisible();
    await expect(Distribution).toBeVisible();
    const RankingBounds = (await Ranking.boundingBox())!;
    const DistributionBounds = (await Distribution.boundingBox())!;
    const DirectoryBounds = (await Directory.boundingBox())!;
    expect(RankingBounds.y + RankingBounds.height).toBeLessThanOrEqual(DirectoryBounds.y);
    expect(DistributionBounds.y + DistributionBounds.height).toBeLessThanOrEqual(DirectoryBounds.y);
    if (Width >= 1024)
        expect(DistributionBounds.x).toBeGreaterThanOrEqual(RankingBounds.x + RankingBounds.width - 1);
    if (Width >= 1280) await expect(TotalUpload).toBeInViewport();
    const Workspace = page.getByRole('tabpanel').filter({ has: Directory });
    const ListBounds = (await Workspace.boundingBox())!;
    await SessionTable.getByRole('button', { name: 'session-1001', exact: true }).click();
    const Inspector = page.getByRole('region', { name: 'Session session-1001 详情', exact: true });
    await expect(Inspector.getByText('Process PRISM-DEMO-01 · Generation 42')).toBeVisible();
    await expect(Directory).toBeHidden();
    await expect(TotalUpload).toBeHidden();
    await expect(Inspector.getByText('累计上行', { exact: true })).toBeVisible();
    const DetailBounds = (await Inspector.boundingBox())!;
    expect(Math.abs(DetailBounds.width - ListBounds.width)).toBeLessThanOrEqual(2);
    const Main = page.locator('#main-content');
    const MainBounds = await Main.boundingBox();
    expect(MainBounds).not.toBeNull();
    expect(MainBounds!.width).toBeCloseTo(Math.min(Width - MainBounds!.x, 1280), 0);
    const Overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(Overflow).toBeLessThanOrEqual(1);
    await page.getByRole('button', { name: '返回连接列表', exact: true }).click();
    await expect(Inspector).toBeHidden();
    await expect(Directory).toBeFocused();
    if (Width >= 1280) await expect(TotalUpload).toBeInViewport();
});

test('概览调度随趋势展示，宽屏端口、账户与协议在同一排', async ({ page }) => {
    await page.goto('/?source=demo');
    const Protocol = page.getByText('协议使用', { exact: true });
    const Worker = page.getByText('Worker 调度', { exact: true });
    const Ingress = page.getByText('监听端口', { exact: true });
    const Account = page.getByText('账户使用', { exact: true });
    await expect(Protocol).toBeVisible();
    await expect(Worker).toBeVisible();
    await expect(Ingress).toBeVisible();
    await expect(Account).toBeVisible();
    const ProtocolBounds = await Protocol.boundingBox(),
        WorkerBounds = await Worker.boundingBox();
    const IngressBounds = await Ingress.boundingBox(),
        AccountBounds = await Account.boundingBox();
    expect(ProtocolBounds).not.toBeNull();
    expect(WorkerBounds).not.toBeNull();
    expect(IngressBounds).not.toBeNull();
    expect(AccountBounds).not.toBeNull();
    if (page.viewportSize()!.width >= 1280) {
        expect(Math.abs(IngressBounds!.y - AccountBounds!.y)).toBeLessThan(3);
        expect(Math.abs(AccountBounds!.y - ProtocolBounds!.y)).toBeLessThan(3);
        expect(WorkerBounds!.y).toBeLessThan(AccountBounds!.y);
    } else {
        expect(WorkerBounds!.y).toBeLessThan(IngressBounds!.y);
        expect(IngressBounds!.y).toBeLessThan(AccountBounds!.y);
        expect(ProtocolBounds!.y).toBeGreaterThan(AccountBounds!.y);
    }
});
