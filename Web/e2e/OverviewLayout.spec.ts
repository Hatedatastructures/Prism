import { expect, test } from '@playwright/test';

test('概览显示端口、延迟覆盖与连接趋势，入口链接保留演示来源', async ({ page }) => {
    await page.goto('/?source=demo&range=1h');
    await expect(page.getByRole('heading', { name: '监听端口' })).toBeVisible();
    await expect(page.getByText('Worker 延迟：未采集 · 内存分配延迟：未采集')).toBeVisible();
    await expect(page.getByRole('heading', { name: '连接活动' })).toBeVisible();
    await expect(page.getByRole('navigation', { name: '顶部导航' })).toHaveCount(0);
    await page.getByRole('link', { name: '查看入口', exact: true }).click();
    await expect(page).toHaveURL(/\/ingresses\?.*source=demo/);
    expect(new URL(page.url()).searchParams.get('range')).toBe('1h');
});

test('概览折叠判定依据时仍显示接入异常和不可恢复的事件缺口', async ({ page }) => {
    await page.goto('/?source=demo');
    const Status = page.getByRole('region', { name: '运行状态与数据质量', exact: true });
    const Evidence = Status.locator('details');
    await expect(Evidence).not.toHaveAttribute('open', '');
    await expect(Status.getByText('运行状态需核对', { exact: true })).toBeVisible();
    await expect(Status.getByRole('status')).toContainText('累计观测丢弃 12');
    await expect(Status.getByRole('status')).toContainText('不可恢复范围：612–615');
    await Status.locator('summary').click();
    await expect(Evidence).toHaveAttribute('open', '');
    await expect(Evidence.getByText('Process PRISM-DEMO-01 · G42', { exact: true })).toBeVisible();
    await expect(Evidence).toContainText('识别准入 P95 桶下界（整数 ms）');
    await Evidence.locator('summary').press('Escape');
    await expect(Evidence).not.toHaveAttribute('open', '');
    await expect(Evidence.locator('summary')).toBeFocused();
    await expect(Status.getByRole('status')).toBeVisible();
});

test('首页资源预览最多三条并保留载入范围和 Worker 复合身份', async ({ page }) => {
    await page.goto('/?source=demo&range=1h');
    const Names = ['监听端口', 'Worker 调度', '账户使用', '协议使用'];
    for (const Name of Names) {
        const Preview = page.getByRole('region', { name: Name, exact: true });
        await expect(Preview.getByRole('heading', { name: Name, exact: true })).toBeVisible();
        await expect(Preview).toContainText('展示 3 /');
        if ((page.viewportSize()?.width ?? 0) < 1024) {
            const Expand = Preview.getByRole('button', { name: `展开${Name}预览`, exact: true });
            await expect(Expand).toHaveAttribute('aria-expanded', 'false');
            await expect(Preview.locator('ul')).not.toBeVisible();
            await Expand.click();
        }
        await expect(Preview.locator('ul > li')).toHaveCount(3);
        await expect(Preview.locator('ul')).toBeVisible();
    }
    const Worker = page.getByRole('region', { name: 'Worker 调度', exact: true }).locator('ul a').first();
    const Href = new URL(await Worker.getAttribute('href') ?? '', page.url());
    expect(Href.searchParams.get('worker')).toBe('worker-01');
    expect(Href.searchParams.get('process')).toBe('PRISM-DEMO-01');
    expect(Href.searchParams.get('generation')).toBe('42');
    expect(Href.searchParams.get('source')).toBe('demo');
    expect(Href.searchParams.get('range')).toBe('1h');
    const Accounts = page.getByRole('region', { name: '账户使用', exact: true }).locator('ul a');
    const Ids = await Accounts.evaluateAll(Links => Links.map(Link => new URL((Link as HTMLAnchorElement).href).searchParams.get('account')));
    expect(Ids).toEqual(['acct-blue-hour', 'acct-northstar', 'acct-paper-plane']);
});

test('单个资源样本显示紧凑等待状态而不保留空图高度', async ({ page }) => {
    // 固定采样时间以保持单样本，保留 React 与 Query 所需的正常计时器调度。
    await page.clock.setFixedTime(new Date());
    await page.goto('/?source=demo');
    const Resources = page.getByRole('region', { name: '资源趋势', exact: true });
    await expect(Resources).toContainText('本页采样 1 次');
    await expect(Resources.getByText('等待连续采样后显示趋势')).toHaveCount(2);
    await expect(Resources.locator('.time-series-chart')).toHaveCount(0);
    const Sections = Resources.locator(':scope > section');
    await expect(Sections).toHaveCount(2);
    for (const Section of await Sections.all()) {
        const Bounds = await Section.boundingBox();
        expect(Bounds).not.toBeNull();
        expect(Bounds!.height).toBeLessThan(280);
    }
});

test('切换侧栏后仍可访问页面', async ({ page }) => {
    await page.goto('/?source=demo');
    await page.getByRole('button', { name: '展开或收起导航' }).click();
    const Accounts = page.locator('[data-sidebar="sidebar"] a[href^="/accounts"]');
    await expect(Accounts).toBeVisible();
    await Accounts.click();
    await expect(page).toHaveURL(/\/accounts\?.*source=demo/);
});
