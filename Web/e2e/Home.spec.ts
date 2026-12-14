import { expect, test } from '@playwright/test';

test('真实概览首次请求失败时只给出一次错误，键盘重试后保留焦点', async ({ page }) => {
    let Attempts = 0;
    await page.route('**/Operations/**', Route => {
        Attempts += 1;
        return Route.abort('connectionrefused');
    });
    await page.goto('/?source=live');
    const Main = page.getByRole('main');
    const Retry = Main.getByRole('button', { name: '重试读取', exact: true });
    await expect(Main.getByRole('alert')).toHaveCount(1);
    await expect(Retry).toBeEnabled();
    const First = Attempts;
    await Retry.press('Enter');
    await expect.poll(() => Attempts).toBeGreaterThan(First);
    await expect(Retry).toBeEnabled();
    await expect(Retry).toBeFocused();
    await expect(Main.getByRole('alert')).toHaveCount(1);
    await expect(Main.getByRole('region', { name: '运行指标', exact: true })).toHaveCount(0);
});

test('概览显示端口、延迟覆盖与连接活动，入口链接保留演示来源', async ({ page }) => {
    await page.goto('/?source=demo&range=1h');
    await expect(page.getByRole('heading', { name: '监听端口' })).toBeVisible();
    await expect(page.getByText('Worker 延迟：未采集 · 内存分配延迟：未采集')).toBeVisible();
    await expect(page.getByRole('heading', { name: '连接活动' })).toBeVisible();
    await expect(page.getByText('传输完成', { exact: true })).toBeVisible();
    await expect(page.getByText('错误占比', { exact: true })).toBeVisible();
    await expect(page.getByRole('group', { name: /^TCP 活动 Session/ })).toHaveCount(0);
    await expect(page.getByRole('navigation', { name: '顶部导航' })).toHaveCount(0);
    const Alerts = page.getByRole('region', { name: '近期告警', exact: true });
    await expect(Alerts.getByRole('listitem')).toHaveCount(2);
    await expect(Alerts.getByRole('listitem').first()).toContainText('Worker 正在排空');
    await expect(Alerts.getByRole('listitem').last()).toContainText('出站 Stream 提前关闭');
    const EventsHref = new URL(
        (await Alerts.getByRole('link', { name: '查看事件' }).getAttribute('href'))!,
        page.url(),
    );
    expect(EventsHref.pathname).toBe('/events');
    expect(EventsHref.searchParams.get('source')).toBe('demo');
    expect(EventsHref.searchParams.get('range')).toBe('1h');
    await page.getByRole('link', { name: '查看端口', exact: true }).click();
    await expect(page).toHaveURL(/\/ingresses\?.*source=demo/);
    expect(new URL(page.url()).searchParams.get('range')).toBe('1h');
});

test('概览中读取传输和线程统计口径，点击分流记录后保留完整身份', async ({ page }) => {
    await page.goto('/?source=demo&range=1h');
    const Info = page.getByRole('button', { name: '查看连接统计口径' });
    await Info.press('Enter');
    await expect(page.getByRole('dialog', { name: '连接统计口径' })).toContainText('包括复用子流');
    await page.keyboard.press('Escape');
    await expect(Info).toBeFocused();
    const Board = page.getByRole('region', { name: '线程分流', exact: true });
    const Explain = Board.getByRole('button', { name: '查看线程分流口径' });
    await Explain.press('Enter');
    await expect(page.getByRole('dialog', { name: '线程分流口径' })).toContainText('遇满后可以重试');
    await page.keyboard.press('Escape');
    await expect(Explain).toBeFocused();
    await Board.getByRole('link', { name: /^worker-02/ }).click();
    const Destination = new URL(page.url());
    expect(Destination.pathname).toBe('/workers');
    expect(Object.fromEntries(Destination.searchParams)).toMatchObject({
        worker: 'worker-02', process: 'PRISM-DEMO-01', generation: '42', range: '1h', source: 'demo',
    });
    await expect(page.getByRole('heading', { name: 'worker-02', exact: true })).toBeVisible();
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

test('概览首屏呈现主趋势，展开判定依据尊重减少动态效果', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('/?source=demo');
    const Status = page.getByRole('region', { name: '运行状态与数据质量' });
    await expect(Status.getByRole('status')).toContainText('不可恢复范围：612–615');
    const Chart = page.getByRole('group', { name: /^历史流量速率趋势/ });
    await expect(Chart).toBeVisible();
    const Viewport = page.viewportSize()!;
    const Plot = (await Chart.boundingBox())!;
    const VisiblePlotHeight = Viewport.width >= 1440 ? Plot.height : Plot.height / 2;
    expect(Plot.y + VisiblePlotHeight).toBeLessThanOrEqual(Viewport.height);
    const Evidence = Status.locator('details');
    await Evidence.locator('summary').press('Enter');
    await expect(Evidence).toHaveAttribute('open', '');
    await expect(Evidence.getByText('实例身份', { exact: true })).toBeVisible();
    const Animation = await Evidence.locator('.overview-status-evidence-body').evaluate(
        Element => getComputedStyle(Element).animationName,
    );
    expect(Animation).toBe('none');
});

test('可从主图查看采样口径并用 Escape 回到信息按钮', async ({ page }) => {
    await page.goto('/?source=demo');
    const Chart = page.getByRole('region', { name: '流量趋势分析', exact: true });
    const Info = Chart.getByRole('button', { name: '查看流量采样信息', exact: true });
    const Details = page.getByRole('dialog', { name: '流量采样信息', exact: true });
    await Info.press('Enter');
    await expect(Details).toContainText('有效载荷速率');
    await expect(Details).toContainText('峰值取自所选时间范围');
    await page.keyboard.press('Escape');
    await expect(Details).toBeHidden();
    await expect(Info).toBeFocused();
});

test('流量图例支持键盘切换高亮并保留两条曲线', async ({ page }) => {
    await page.goto('/?source=demo');
    const Legend = page.getByRole('group', { name: '图例', exact: true });
    const Down = Legend.getByRole('button', { name: '高亮下行曲线', exact: true });
    const Up = Legend.getByRole('button', { name: '高亮上行曲线', exact: true });
    const Plot = page.getByRole('group', { name: /^历史流量速率趋势/ });
    await expect(Down).toBeEnabled();
    await expect(Plot).toBeVisible();
    await Down.press('Enter');
    await expect(Down).toHaveAttribute('aria-pressed', 'true');
    await expect(Plot.locator('.is-focused path[stroke]').first()).toBeVisible();
    await expect(Plot.locator('.is-dimmed path[stroke]').first()).toBeVisible();
    await Up.press('Space');
    await expect(Down).toHaveAttribute('aria-pressed', 'false');
    await expect(Up).toHaveAttribute('aria-pressed', 'true');
    await expect(Plot.locator('.is-focused path[stroke-dasharray]').first()).toBeVisible();
    await Up.press('Enter');
    await expect(Up).toHaveAttribute('aria-pressed', 'false');
    await expect(Plot.locator('.is-focused')).toHaveCount(0);
});

test('首页资源预览最多三条并保留载入范围和 Worker 复合身份', async ({ page }) => {
    await page.goto('/?source=demo&range=1h');
    const Names = ['监听端口', '账户使用', '协议使用'];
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
    const Board = page.getByRole('region', { name: '线程分流', exact: true });
    await expect(Board.getByRole('heading', { name: 'Worker 调度' })).toBeVisible();
    await expect(Board).toContainText('接收中 2 / 4');
    await expect(Board.locator('ul > li')).toHaveCount(4);
    await expect(Board.locator('ul')).toBeVisible();
    await expect(page.getByRole('region', { name: '运行资源目录' }).locator('a[href^="/workers"]')).toHaveCount(0);
    const Worker = Board.locator('ul a').first();
    const Href = new URL((await Worker.getAttribute('href')) ?? '', page.url());
    expect(Href.searchParams.get('worker')).toBe('worker-01');
    expect(Href.searchParams.get('process')).toBe('PRISM-DEMO-01');
    expect(Href.searchParams.get('generation')).toBe('42');
    expect(Href.searchParams.get('source')).toBe('demo');
    expect(Href.searchParams.get('range')).toBe('1h');
    const Accounts = page.getByRole('region', { name: '账户使用', exact: true }).locator('ul a');
    const Ids = await Accounts.evaluateAll(Links =>
        Links.map(Link => new URL((Link as HTMLAnchorElement).href).searchParams.get('account')),
    );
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

test('从当前视口的主导航进入账户并保留来源', async ({ page }) => {
    await page.goto('/?source=demo');
    if (page.viewportSize()!.width < 1024) {
        await page.getByRole('button', { name: '展开或收起导航' }).click();
    }
    const Accounts = page.getByRole('navigation', { name: '主导航', exact: true })
        .getByRole('link', { name: '账户', exact: true });
    await expect(Accounts).toBeVisible();
    await Accounts.click();
    await expect(page).toHaveURL(/\/accounts\?.*source=demo/);
});
