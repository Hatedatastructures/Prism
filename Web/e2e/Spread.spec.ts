/** @file 常用读数直接平铺，低频诊断和操作按需打开。 */
import { expect, test } from '@playwright/test';

test('账户平铺额度明细、累计错误和限制，核对策略及切换身份不串数', async ({ page }) => {
    await page.goto('/accounts?source=demo&account=acct-northstar&range=15m');
    const Inspector = page.getByRole('region', { name: '账户详情', exact: true });
    const Limits = Inspector.getByRole('region', { name: '生效限制' });
    const Portion = Inspector.getByRole('region', { name: '账户占比' });
    const Quota = Inspector.getByRole('region', { name: '账户周期额度' });
    await expect(Portion).toContainText('同代账户 5 个');
    await expect(Portion.locator('dd').first()).toContainText('2 / 4');
    await expect(Portion.locator('b').first()).toHaveText('50%');
    await expect(Inspector.locator('.account-transfer-events')).toContainText('0.36%');
    await expect(Limits.locator('dd')).toHaveCount(4);
    await expect(Limits.locator('dd').first()).toHaveText('64');
    for (const Name of ['已结算', '在途预约', '异常未结清占额', '超额', '周期开始', '下次重置']) {
        await expect(Quota.getByText(Name, { exact: true })).toBeVisible();
    }
    await expect(Quota.getByRole('button', { name: '提交调整' })).toHaveCount(0);
    await Limits.getByRole('button', { name: '核对来源' }).press('Enter');
    const Policy = Inspector.getByRole('tab', { name: '策略来源' });
    await expect(Policy).toHaveAttribute('aria-selected', 'true');
    await expect(Policy).toBeFocused();
    await Inspector.getByRole('tab', { name: '身份与流量' }).click();
    await Quota.getByRole('button', { name: '查看额度账本' }).press('Enter');
    await expect(Inspector.getByRole('tab', { name: '周期额度' })).toBeFocused();
    if (page.viewportSize()!.width < 768) await page.getByRole('button', { name: '返回账户目录' }).click();
    const Directory = page.getByRole('list', { name: '账户列表' });
    const Blue = Directory.getByRole('button', { name: /blue-hour/ });
    await expect(Blue.locator('.account-directory-traffic')).toContainText('MiB');
    await page.getByLabel('搜索账户', { exact: true }).fill('blue-hour');
    await expect(Directory.getByRole('listitem')).toHaveCount(1);
    await Blue.click();
    await expect(Inspector.getByRole('heading', { name: 'blue-hour', exact: true })).toBeVisible();
    await expect(Inspector.getByRole('tab', { name: '身份与流量' })).toHaveAttribute('aria-selected', 'true');
    await expect(Portion).toHaveCount(0);
    await expect(Inspector.getByRole('region', { name: '所在组概况' })).toContainText('标准用户');
    if (page.viewportSize()!.width < 768) await page.getByRole('button', { name: '返回账户目录' }).click();
    await page.getByLabel('搜索账户', { exact: true }).clear();
    await expect(Directory.getByRole('listitem')).toHaveCount(5);
    await Blue.click();
    await page.getByRole('button', { name: '刷新快照' }).click();
    await expect(Portion.locator('dd').first()).toContainText('1 / 4');
    await expect(Portion.locator('b').first()).toHaveText('25%');
    await expect(Inspector.locator('.account-traffic')).not.toContainText('58.6 MiB');
});

test('协议端口联动保留时间与来源，筛选不改变端口总数和未采集窗口', async ({ page }) => {
    await page.goto('/protocols?source=demo&range=15m');
    const Ports = page.getByRole('group', { name: 'SOCKS5 同类型端口' });
    await expect(Ports.getByRole('link')).toHaveCount(2);
    const Socks = page.locator('.protocol-row').filter({ has: Ports });
    await expect(Socks.locator('.protocol-directions')).toContainText('累计上行');
    await expect(Socks.locator('.protocol-latency')).toContainText('个样本');
    await Ports.getByRole('link', { name: /UDP 1080/ }).press('Enter');
    await expect(page).toHaveURL(/\/ingresses\?/);
    expect(Object.fromEntries(new URL(page.url()).searchParams)).toMatchObject({
        source: 'demo', range: '15m', ingress: 'udp-main', transport: 'udp',
    });
    const Filter = page.getByRole('group', { name: '按代理协议筛选端口' });
    const Cards = page.getByRole('list', { name: '端口记录' }).getByRole('listitem');
    const Totals = page.getByRole('group', { name: '端口汇总' });
    await expect(Cards).toHaveCount(3);
    await expect(Cards.locator('.port-window')).toHaveCount(3);
    const Summary = await Totals.innerText();
    const Tcp = page.getByRole('region', { name: 'tcp-main 时段统计' });
    await expect(Tcp.locator('dd').first()).toContainText(/KiB\/s/);
    await expect(Tcp.locator('dd').last()).toContainText(/[1-9]/);
    await Filter.getByRole('button', { name: /VLESS/ }).click();
    await expect(Cards).toHaveCount(2);
    await expect(Tcp).toHaveCount(0);
    await expect(page.getByRole('region', { name: 'quic-edge 时段统计' })).toContainText('最后流量样本');
    expect(await Totals.innerText()).toBe(Summary);
    await Filter.getByRole('button', { name: /SOCKS5/ }).click();
    await expect(Cards).toHaveCount(2);
    await expect(Tcp).toBeVisible();
    await expect(page.locator('.port-grid')).not.toContainText('quic-edge');
    await Filter.getByRole('button', { name: /全部端口/ }).click();
    await expect(Cards).toHaveCount(3);
    expect(new URL(page.url()).searchParams.has('ingress_protocol')).toBe(false);
});

test('概览的活动和调度能直接对照，桌面核对证据不推走线程表', async ({ page }) => {
    await page.goto('/?source=demo');
    const Facts = page.locator('.overview-connection-facts');
    await expect(Facts.locator('dt')).toHaveText(['活跃 Session', '活跃账户', '传输完成', '错误占比', '识别准入 P95']);
    const Work = page.getByRole('region', { name: '线程分流' });
    await expect(Work.locator('.dispatch-item')).toHaveCount(4);
    const Evidence = page.locator('.overview-status-evidence');
    await page.evaluate(() => document.fonts.ready);
    const Position = () => Work.evaluate(Node => Math.round(Node.getBoundingClientRect().y + scrollY));
    const Before = await Position();
    await Evidence.locator('summary').press('Enter');
    await expect(Evidence.getByRole('region', { name: '实例与判定依据详情' })).toBeVisible();
    if (page.viewportSize()!.width >= 1280) {
        expect(Math.abs((await Position()) - Before)).toBeLessThanOrEqual(1);
        const Columns = await Work.locator('.dispatch-item').evaluateAll(Nodes =>
            Nodes.map(Node => Array.from(Node.querySelectorAll('.dispatch-stats > span'), Cell =>
                Math.round(Cell.getBoundingClientRect().right))));
        for (const Row of Columns) expect(Row).toEqual(Columns[0]);
    }
    await page.keyboard.press('Escape');
    await expect(Evidence.locator('summary')).toBeFocused();
    await expect(Evidence).not.toHaveAttribute('open');
    if (page.viewportSize()!.width <= 768) {
        await Evidence.locator('summary').click();
        const FirstWorker = Work.locator('.dispatch-item').first();
        await FirstWorker.evaluate(Node => Node.scrollIntoView({ block: 'center', behavior: 'instant' }));
        const Box = (await FirstWorker.boundingBox())!;
        await page.mouse.move(Box.x + Box.width / 2, Box.y + Box.height / 2);
        await page.mouse.down();
        await expect(Evidence).toHaveAttribute('open', '');
        expect((await FirstWorker.boundingBox())!.y).toBeCloseTo(Box.y, 0);
        await page.mouse.up();
        await expect(page.getByRole('dialog', { name: '线程诊断' })).toBeVisible();
        await page.keyboard.press('Escape');
        await page.goBack();
        await expect(Work).toBeVisible();
    }
    await Work.getByRole('link', { name: '全部线程' }).click();
    await expect(page.locator('.worker-tile')).toHaveCount(4);
    if (page.viewportSize()!.width >= 768) {
        const First = page.locator('.worker-tile').first();
        await expect(First.locator('.worker-throughput')).toBeVisible();
        await expect(First.locator('.worker-throughput b')).toHaveCount(5);
        await expect(First.locator('.worker-percent')).toHaveText('5.47%');
        await expect(First.locator('.worker-dropped')).toContainText('事件丢弃 0');
    }
});

test('五页在宽屏使用可用空间，窄屏数据不撑开画布', async ({ page }) => {
    const Width = page.viewportSize()!.width;
    for (const [Route, Target] of [
        ['/', '.overview-monitor-body'], ['/accounts', '.account-console'], ['/ingresses', '.port-board'],
        ['/workers', '.worker-board'], ['/protocols', '.protocol-board'],
    ] as const) {
        await page.goto(Route + '?source=demo&range=15m');
        const Area = page.locator(Target);
        await expect(Area).toBeVisible();
        await page.evaluate(() => document.fonts.ready);
        const Rect = (await Area.boundingBox())!;
        expect(Rect.x).toBeGreaterThanOrEqual(0);
        expect(Rect.x + Rect.width).toBeLessThanOrEqual(Width + 1);
        if (Width >= 1920) expect(Rect.width).toBeGreaterThan(Width * .8);
        expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(Width);
    }
});
