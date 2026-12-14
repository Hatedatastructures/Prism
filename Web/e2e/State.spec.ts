import { expect, test, type Locator, type Page } from '@playwright/test';
import { ExpectAccountIdentity } from './Present';

const BoundaryWidths = [767, 768, 767, 768, 1023, 1024, 1023, 1024, 1279, 1280, 1279, 1280, 1440];
const DraftWidths = [1440, 390, 768, 1280, 1440];

test('账户选择跨断点双向切换时保留 URL 和账户身份', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/accounts?source=demo');
    const Choice = page
        .getByRole('list', { name: '账户列表', exact: true, includeHidden: true })
        .getByRole('button', { name: 'blue-hour acct-blue-hour', exact: true, includeHidden: true });
    await Choice.click();
    const Inspector = page.getByRole('region', { name: '账户详情', exact: true });
    await ExpectAccountIdentity(Inspector, 'acct-blue-hour', '42');
    const SelectedUrl = page.url();
    expect(new URL(SelectedUrl).searchParams.get('account')).toBe('acct-blue-hour');

    for (const Width of BoundaryWidths) {
        await test.step(`${Width}px 保留所选账户`, async () => {
            await page.setViewportSize({ width: Width, height: 900 });
            await expect(Inspector.getByRole('heading', { name: 'blue-hour', exact: true })).toBeVisible();
            await ExpectAccountIdentity(Inspector, 'acct-blue-hour', '42');
            await expect(Choice).toHaveAttribute('aria-pressed', 'true');
            await expect(page).toHaveURL(SelectedUrl);
            await ExpectNoPageOverflow(page);
        });
    }

    await page.setViewportSize({ width: 390, height: 844 });
    const Tabs = Inspector.getByRole('tablist');
    await expect(Tabs.getByRole('tab', { name: '策略来源', exact: true })).toBeInViewport({ ratio: 1 });
    await expect.poll(() => Tabs.evaluate(Element => Element.scrollWidth - Element.clientWidth)).toBeLessThanOrEqual(1);
});

test('用户组选择跨断点双向切换时保留 URL 和成员范围', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/user-groups?source=demo');
    const Choice = page
        .getByRole('list', { name: '用户组列表', exact: true, includeHidden: true })
        .getByRole('button', { name: /标准用户.*group-standard/, includeHidden: true });
    await Choice.click();
    const Inspector = page.getByRole('region', { name: '用户组详情', exact: true });
    await expect(Inspector.getByText('Group ID · group-standard', { exact: true })).toBeVisible();
    const SelectedUrl = page.url();
    expect(new URL(SelectedUrl).searchParams.get('group')).toBe('group-standard');

    for (const Width of BoundaryWidths) {
        await test.step(`${Width}px 保留所选用户组`, async () => {
            await page.setViewportSize({ width: Width, height: 900 });
            await expect(Inspector.getByRole('heading', { name: '标准用户', exact: true })).toBeVisible();
            await expect(Inspector.getByText('Group ID · group-standard', { exact: true })).toBeVisible();
            await expect(Inspector.getByRole('table', { name: '用户组成员', exact: true })).toContainText(
                'acct-blue-hour',
            );
            await expect(Choice).toHaveAttribute('aria-pressed', 'true');
            await expect(page).toHaveURL(SelectedUrl);
            await ExpectNoPageOverflow(page);
        });
    }
});

test('配置跨视口保留精确草稿、差异和校验状态，编辑后重新要求校验', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/configuration?source=demo');
    const Editor = page.getByRole('textbox', { name: '配置 JSON', exact: true });
    await expect(Editor).toBeEditable();
    const Baseline = JSON.parse(await Editor.inputValue()) as { Runtime: { WorkerCount: number } };
    const Draft = structuredClone(Baseline);
    Draft.Runtime.WorkerCount += 1;
    const DraftText = `\n${JSON.stringify(Draft, null, 2)}\n  `;
    await Editor.fill(DraftText);
    const Expected = {
        Text: DraftText,
        BeforeWorkerCount: Baseline.Runtime.WorkerCount,
        AfterWorkerCount: Draft.Runtime.WorkerCount,
        Validated: false,
        Url: page.url(),
    };

    for (const Width of DraftWidths) {
        await test.step(`${Width}px 保留未校验草稿`, async () => {
            await page.setViewportSize({ width: Width, height: 900 });
            await ExpectDraft(page, Expected);
        });
    }

    await page.getByRole('button', { name: '校验草稿', exact: true }).click();
    const ValidationMessage = page.getByRole('alert').filter({
        hasText: 'Validate Only 通过；未修改运行配置或配置文件。',
    });
    await expect(ValidationMessage).toBeVisible();
    for (const Width of DraftWidths) {
        await test.step(`${Width}px 保留精确文本的校验结果`, async () => {
            await page.setViewportSize({ width: Width, height: 900 });
            await ExpectDraft(page, { ...Expected, Validated: true });
            await expect(ValidationMessage).toBeVisible();
        });
    }

    const EditedText = `${DraftText}\n`;
    await Editor.fill(EditedText);
    for (const Width of [390, 1440]) {
        await page.setViewportSize({ width: Width, height: 900 });
        await ExpectDraft(page, { ...Expected, Text: EditedText });
        await expect(ValidationMessage).toHaveCount(0);
        await expect(page.getByRole('status')).toContainText(
            '请先校验当前这份准确文本；任何编辑都会使校验失效。',
        );
    }
});

test('Session 跨断点保留五字段身份，返回目录保留筛选和恢复焦点', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/sessions?source=demo&q=session-1002');
    const ListUrl = page.url();
    await page.getByRole('button', { name: 'session-1002', exact: true }).click();
    const Inspector = page.getByRole('region', { name: 'Session session-1002 详情', exact: true });
    await expect(Inspector.getByRole('heading', { name: 'session-1002', exact: true })).toBeVisible();
    const SelectedUrl = page.url();
    const Identity = {
        session: 'session-1002',
        process: 'PRISM-DEMO-01',
        identity_worker: 'worker-02',
        identity_account: 'acct-blue-hour',
        generation: '42',
    };
    for (const [Key, Value] of Object.entries(Identity)) {
        expect(new URL(SelectedUrl).searchParams.get(Key)).toBe(Value);
    }

    for (const Width of BoundaryWidths) {
        await test.step(`${Width}px 保留完整 Session 身份`, async () => {
            await page.setViewportSize({ width: Width, height: 900 });
            await expect(Inspector.getByRole('heading', { name: 'session-1002', exact: true })).toBeVisible();
            await expect(
                Inspector.getByText('Process PRISM-DEMO-01 · Generation 42', { exact: true }),
            ).toBeVisible();
            await expect(
                Inspector.getByRole('definition').filter({ hasText: 'acct-blue-hour' }),
            ).toBeVisible();
            await expect(Inspector.getByRole('definition').filter({ hasText: 'worker-02' })).toBeVisible();
            await expect(Inspector.getByRole('region', { name: '连接路径', exact: true })).toContainText(
                '192.0.2.41:8443',
            );
            await expect(page).toHaveURL(SelectedUrl);
            await ExpectNoPageOverflow(page);
        });
    }

    await page.setViewportSize({ width: 390, height: 844 });
    const Directory = page.getByRole('region', { name: 'Session 连接列表', exact: true });
    await expect(Directory).toBeHidden();
    await page.getByRole('button', { name: '返回连接列表', exact: true }).click();
    await expect(Inspector).toBeHidden();
    await expect(Directory).toBeVisible();
    await expect(Directory).toBeFocused();
    await expect(page).toHaveURL(ListUrl);
    await expect(page.getByRole('searchbox', { name: '搜索 Session', exact: true })).toHaveValue('session-1002');
    await expect(Directory.getByRole('list', { name: 'Session 列表', exact: true }).getByRole('listitem')).toHaveCount(1);
    await page.goForward();
    await expect(Inspector).toBeVisible();
    await expect(page).toHaveURL(SelectedUrl);
    await page.setViewportSize({ width: 1280, height: 900 });
    await expect(Inspector.getByText('Process PRISM-DEMO-01 · Generation 42', { exact: true })).toBeVisible();
    await expect(page).toHaveURL(SelectedUrl);
    await ExpectNoPageOverflow(page);
});

test('资源趋势的四个手机页签均完整可见，End 与 Home 保持键盘切换', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto('/resources?source=demo');
    const List = page.getByRole('tablist', { name: '资源趋势类型', exact: true });
    const First = List.getByRole('tab', { name: '内存用量', exact: true });
    const Last = List.getByRole('tab', { name: '识别准入延迟', exact: true });
    await expect(List).toBeVisible();
    await List.scrollIntoViewIfNeeded();
    const Tabs = List.getByRole('tab');
    await expect(Tabs).toHaveCount(4);
    for (const Tab of await Tabs.all()) await ExpectTabInsideList(Tab);
    await expect(First).toHaveAttribute('aria-selected', 'true');
    const MemoryPanel = page.getByRole('tabpanel', { name: '内存用量', exact: true });
    const LatencyPanel = page.getByRole('tabpanel', { name: '识别准入延迟', exact: true });
    await expect(MemoryPanel).toBeVisible();
    await expect(MemoryPanel).toContainText(
        '三个值覆盖范围不同，不能相加；PMR 是请求字节，BytePool 是整块预约量。',
    );
    expect(await List.evaluate(Element => Element.scrollWidth - Element.clientWidth)).toBeLessThanOrEqual(1);
    await ExpectNoPageOverflow(page);

    await First.focus();
    await page.keyboard.press('End');
    await expect(Last).toBeFocused();
    await expect(Last).toHaveAttribute('aria-selected', 'true');
    await ExpectTabInsideList(Last);
    await expect(LatencyPanel).toBeVisible();
    await expect(LatencyPanel).toContainText(
        '识别准入的累计分位桶下界，单位为向下取整的整数毫秒；不是内存分配耗时。',
    );
    await expect(MemoryPanel).toBeHidden();
    await ExpectNoPageOverflow(page);

    await page.keyboard.press('Home');
    await expect(First).toBeFocused();
    await expect(First).toHaveAttribute('aria-selected', 'true');
    await ExpectTabInsideList(First);
    await expect(MemoryPanel).toBeVisible();
    await expect(MemoryPanel).toContainText(
        '三个值覆盖范围不同，不能相加；PMR 是请求字节，BytePool 是整块预约量。',
    );
    await expect(LatencyPanel).toBeHidden();
    await expect.poll(() => List.evaluate(Element => Element.scrollLeft)).toBeLessThanOrEqual(1);
    await ExpectNoPageOverflow(page);
});

async function ExpectTabInsideList(Tab: Locator): Promise<void> {
    await expect
        .poll(() =>
            Tab.evaluate(Element => {
                const List = Element.closest('[role="tablist"]')!;
                const Bounds = Element.getBoundingClientRect();
                const Container = List.getBoundingClientRect();
                return Math.max(
                    Container.left - Bounds.left,
                    Bounds.right - Container.right,
                    Container.top - Bounds.top,
                    Bounds.bottom - Container.bottom,
                );
            }),
        )
        .toBeLessThanOrEqual(1);
}

async function ExpectDraft(
    PageValue: Page,
    Expected: Readonly<{
        Text: string;
        BeforeWorkerCount: number;
        AfterWorkerCount: number;
        Validated: boolean;
        Url: string;
    }>,
): Promise<void> {
    await expect(PageValue.getByRole('textbox', { name: '配置 JSON', exact: true })).toHaveValue(
        Expected.Text,
    );
    const Workflow = PageValue.getByRole('list', { name: '配置应用流程', exact: true });
    await expect(Workflow.getByRole('listitem').filter({ hasText: '编辑草稿' })).toHaveAttribute(
        'data-state',
        'complete',
    );
    await expect(Workflow.getByRole('listitem').filter({ hasText: '校验草稿' })).toHaveAttribute(
        'data-state',
        Expected.Validated ? 'complete' : 'current',
    );
    await expect(Workflow.locator('li[aria-current="step"] strong')).toHaveText(
        Expected.Validated ? '应用配置' : '校验草稿',
    );
    await expect(Workflow.getByRole('listitem').filter({ hasText: '应用配置' })).not.toHaveAttribute(
        'data-state',
        'complete',
    );
    const Apply = PageValue.getByRole('button', { name: '应用配置', exact: true });
    if (Expected.Validated) await expect(Apply).toBeEnabled();
    else {
        await expect(Apply).toHaveCount(0);
        await expect(PageValue.getByRole('button', { name: '校验草稿', exact: true })).toBeEnabled();
    }
    await PageValue.getByRole('button', { name: '查看差异', exact: true }).click();
    const Difference = PageValue.getByRole('table', { name: '配置变更差异', exact: true });
    const WorkerCountRow = Difference.getByRole('row').filter({
        has: PageValue.getByRole('cell', { name: '$.Runtime.WorkerCount', exact: true }),
    });
    await expect(WorkerCountRow.locator('pre')).toHaveText([
        String(Expected.BeforeWorkerCount),
        String(Expected.AfterWorkerCount),
    ]);
    await PageValue.getByRole('button', { name: '返回编辑', exact: true }).click();
    await expect(PageValue.getByRole('textbox', { name: '配置 JSON', exact: true })).toHaveValue(Expected.Text);
    await expect(PageValue).toHaveURL(Expected.Url);
    await ExpectNoPageOverflow(PageValue);
}

test('宽屏编辑只调整布局，切换差异保留原始草稿和校验步骤', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/configuration?source=demo');
    const Editor = page.getByRole('textbox', { name: '配置 JSON', exact: true });
    const Wide = page.getByRole('button', { name: '宽屏编辑', exact: true });
    const Width = await Editor.evaluate(Element => Element.clientWidth);
    const Source = JSON.parse(await Editor.inputValue());
    Source.Runtime.WorkerCount += 1;
    const Value = `\n${JSON.stringify(Source, null, 2)}\n `;
    await Editor.fill(Value);
    await page.getByRole('button', { name: '校验草稿', exact: true }).click();
    const Apply = page.getByRole('button', { name: '应用配置', exact: true });
    await expect(Apply).toBeEnabled();
    await Wide.press('Enter');
    await expect(Wide).toHaveAttribute('aria-pressed', 'true');
    await expect.poll(() => Editor.evaluate(Element => Element.clientWidth)).toBeGreaterThan(Width);
    await expect(Editor).toHaveValue(Value);
    await page.getByRole('button', { name: '查看差异', exact: true }).click();
    await expect(page.getByRole('table', { name: '配置变更差异' })).toContainText('$.Runtime.WorkerCount');
    await page.getByRole('button', { name: '返回编辑', exact: true }).click();
    await page.getByRole('button', { name: '检查与发布', exact: true }).click();
    await expect(page.getByRole('complementary', { name: '发布检查器' })).toBeFocused();
    await Wide.press('Space');
    await expect(Wide).toHaveAttribute('aria-pressed', 'false');
    await expect(Editor).toHaveValue(Value);
    await expect(Apply).toBeEnabled();
    await ExpectNoPageOverflow(page);
});

test('连接摘要仅展示活跃数量，明细按需打开，关闭后继续显示摘要', async ({ page }) => {
    await page.goto('/sessions?source=demo&range=1h');
    const Summary = page.getByRole('region', { name: '连接摘要', exact: true });
    await expect(Summary.getByText('活跃 Session', { exact: true }).locator('..').locator('dd').first()).toHaveText('4');
    await expect(Summary).toContainText('含排空中');
    await expect(Summary.getByText('活跃账户', { exact: true }).locator('..').locator('dd').first()).toHaveText('3');
    await expect(page.getByRole('heading', { name: '连接清单' })).toHaveCount(0);
    await expect(page.getByRole('searchbox', { name: '搜索 Session' })).toHaveCount(0);
    await expect(page.locator('main')).not.toContainText('session-1001');
    const Open = Summary.getByRole('button', { name: '查看清单', exact: true });
    await Open.press('Enter');
    await expect(page.getByRole('region', { name: 'Session 连接列表' })).toBeFocused();
    await expect(page.getByRole('region', { name: '连接传输量排行' })).toHaveCount(0);
    await page.getByRole('button', { name: '显示统计' }).click();
    await expect(page.getByRole('region', { name: '连接传输量排行' })).toBeVisible();
    await page.getByRole('link', { name: '返回摘要' }).click();
    await expect(Open).toBeFocused();
    expect(new URL(page.url()).searchParams.get('range')).toBe('1h');
    await ExpectNoPageOverflow(page);
});

test('窄屏事件分布可展开和收起，连接清单可从快照直接跳到', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto('/events?source=demo');
    const Timeline = page.getByRole('list', { name: '事件记录', exact: true });
    const First = Timeline.getByRole('listitem').first();
    await expect(First).toBeInViewport();
    const Legend = page.getByRole('list', { name: '已绘制事件的级别计数' });
    await expect(Legend).toBeHidden();
    await page.getByRole('button', { name: '查看分布', exact: true }).press('Enter');
    await expect(Legend).toBeVisible();
    await page.getByRole('button', { name: '收起分布', exact: true }).press('Space');
    await expect(First).toBeInViewport();
    await page.goto('/sessions?source=demo');
    await page.getByRole('button', { name: '查看清单', exact: true }).press('Enter');
    await expect(page.getByRole('region', { name: 'Session 连接列表', exact: true })).toBeFocused();
    await expect(page.getByRole('button', { name: 'session-1001', exact: true })).toBeInViewport();
    await ExpectNoPageOverflow(page);
});

test('在线程方块与诊断之间定位保留范围，停止的对象不提供排空操作', async ({ page }) => {
    await page.goto('/workers?source=demo&range=30d');
    await page.getByRole('button', { name: /worker-04/ }).click();
    const Panel = page.getByRole('region', { name: 'Worker 详情', exact: true });
    await expect(Panel.getByRole('heading', { name: 'worker-04', exact: true })).toBeInViewport();
    await expect(Panel.getByRole('button', { name: '排空 Worker', exact: true })).toHaveCount(0);
    await expect(Panel.getByText(/线程已停止/)).toBeVisible();
    const Dates = Panel.locator('.time-series-chart__axis text').filter({ hasText: /^\d\d\/\d\d$/ });
    await expect(Dates.first()).toBeVisible();
    const Labels = await Dates.allTextContents();
    expect(Labels.length).toBeGreaterThanOrEqual(2);
    expect(new Set(Labels).size).toBe(Labels.length);
    await page.getByRole('button', { name: '定位当前线程' }).click();
    const Row = page.getByRole('button', { name: /worker-04/ });
    await expect(Row).toHaveAttribute('aria-pressed', 'true');
    await expect(Row).toBeFocused();
    await page.reload();
    await expect(Row).toBeVisible();
    expect(new URL(page.url()).searchParams.get('range')).toBe('30d');
    await ExpectNoPageOverflow(page);
});

test('端口和协议同页切换趋势，记录、检索条件和键盘位置都能保留', async ({ page }) => {
    for (const [Path, First, Second, Title] of [
        ['/ingresses?source=demo&ingress_q=main', /TCP 1080 tcp-main/, /UDP 1080 udp-main/, 'udp-main'],
        ['/protocols?source=demo&protocol_view=types', /VLESS vless/, /Trojan trojan/, 'Trojan'],
    ] as const) {
        await page.goto(Path);
        const Protocol = Path.startsWith('/protocols');
        const Previous = page.getByRole('button', { name: First, includeHidden: true });
        const Next = page.getByRole('button', { name: Second, includeHidden: true });
        const Rows = page.locator('.protocol-grid .protocol-row');
        const Positions = () => Rows.evaluateAll(Items => Items.map(Item => {
            const Box = Item.getBoundingClientRect();
            return [Box.left + scrollX, Box.top + scrollY, Box.width, Box.height].map(Math.round);
        }));
        if (Protocol) {
            await expect(Rows.locator('.protocol-spark')).toHaveCount(4);
            await page.evaluate(() => document.fonts.ready);
        }
        const Before = await Positions();
        const Locate = page.getByRole('button', { name: '定位当前记录' });
        await Previous.click();
        await expect(Locate).toBeVisible();
        await expect(page.getByRole('button', { name: '返回完整清单' })).toHaveCount(0);
        await expect(Previous).toHaveAttribute('aria-pressed', 'true');
        if (Protocol) {
            await expect(page.getByRole('dialog', { name: '协议诊断' })).toBeVisible();
            expect(await Positions()).toEqual(Before);
            await page.getByRole('button', { name: '下一项' }).press('Enter');
            await expect(page).toHaveURL(/protocol=trojan/);
        } else await Next.press('Enter');
        await expect(page.getByRole('heading', { name: Title, exact: true })).toBeInViewport();
        await expect(Previous).toBeVisible();
        await expect(Previous).toHaveAttribute('aria-pressed', 'false');
        await expect(Next).toHaveAttribute('aria-pressed', 'true');
        if (Protocol) expect(await Positions()).toEqual(Before);
        await Locate.click();
        await expect(Next).toBeFocused();
        await expect(Next).toBeInViewport();
        await Next.press('Enter');
        if (Protocol) {
            await expect(page.getByRole('heading', { name: Title, exact: true })).toBeVisible();
            await page.keyboard.press('Escape');
            await expect(Next).toBeFocused();
            expect(await Positions()).toEqual(Before);
        }
        await expect(page).toHaveURL(Path);
        await ExpectNoPageOverflow(page);
    }
});

test('来自线程的连接筛选可见，清除后同步移除进程和代次并恢复清单', async ({ page }) => {
    await page.goto('/workers?source=demo&range=1h');
    await page.getByRole('button', { name: /worker-01/ }).click();
    await page.getByRole('link', { name: '查看该线程的连接' }).click();
    const Clear = page.getByRole('button', { name: '清除线程筛选 worker-01' });
    await expect(Clear).toBeVisible();
    await expect(page.getByRole('button', { name: 'session-1001', exact: true })).toBeInViewport();
    await expect(page.getByRole('button', { name: 'session-1002', exact: true })).toHaveCount(0);
    await Clear.click();
    await expect(page.getByRole('button', { name: 'session-1002', exact: true })).toBeVisible();
    const Current = new URL(page.url()).searchParams;
    for (const Key of ['worker', 'process', 'generation']) expect(Current.has(Key)).toBe(false);
    expect(Current.get('range')).toBe('1h');
    await page.getByRole('button', { name: '显示统计' }).press('Enter');
    await expect(page.getByRole('region', { name: '协议分布' })).toContainText('5');
    await ExpectNoPageOverflow(page);
});

test('组内搜索不跨组，未分组账户不触发缺失组提示', async ({ page }) => {
    await page.goto('/user-groups?source=demo&group=group-core&q=missing');
    await expect(page.getByText('当前范围没有成员', { exact: true })).toBeVisible();
    if (page.viewportSize()!.width < 768) await page.getByRole('button', { name: '返回分组目录' }).click();
    await page.getByRole('button', { name: /标准用户.*group-standard/ }).click();
    await expect(page.getByRole('table', { name: '用户组成员' })).toContainText('blue-hour');
    expect(new URL(page.url()).searchParams.has('q')).toBe(false);
    if (page.viewportSize()!.width < 768) await page.getByRole('button', { name: '返回分组目录' }).click();
    await page.getByRole('button', { name: /未分组账户/ }).click();
    await expect(page.getByText('未在当前已载入范围找到指定组', { exact: true })).toHaveCount(0);
    await expect(page.getByRole('table', { name: '用户组成员' })).toContainText('paper-plane');
});

test('概览告警按身份定位原始事件，身份不一致时不会误展开同名事件', async ({ page }) => {
    await page.goto('/?source=demo&range=30d');
    await page.getByRole('link', { name: /出站 Stream 提前关闭/ }).press('Enter');
    const Toggle = page.getByRole('button', { name: '出站 Stream 提前关闭' });
    await expect(Toggle).toHaveAttribute('aria-expanded', 'true');
    await expect(Toggle).toBeFocused();
    await expect(Toggle).toBeInViewport();
    const Route = new URL(page.url());
    expect(Route.searchParams.get('range')).toBe('30d');
    Route.searchParams.set('sequence', '9999');
    await page.goto(Route.href);
    await expect(page.getByText(/当前窗口未找到指定告警/)).toBeVisible();
    await expect(Toggle).toHaveAttribute('aria-expanded', 'false');
    await ExpectNoPageOverflow(page);
});

async function ExpectNoPageOverflow(PageValue: Page): Promise<void> {
    const Overflow = await PageValue.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(Overflow).toBeLessThanOrEqual(1);
}
