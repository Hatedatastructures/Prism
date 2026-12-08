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

async function ExpectNoPageOverflow(PageValue: Page): Promise<void> {
    const Overflow = await PageValue.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(Overflow).toBeLessThanOrEqual(1);
}
