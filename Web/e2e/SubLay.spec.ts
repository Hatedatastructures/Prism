import { expect, test } from '@playwright/test';

test('首页的连接活动紧跟流量趋势并位于入口之前', async ({ page }) => {
    await page.goto('/?source=demo');
    const Trends = page.getByRole('region', { name: '运行趋势' });
    const Traffic = Trends.getByRole('heading', { name: '流量趋势', exact: true });
    const Connections = Trends.getByRole('heading', { name: '连接活动', exact: true });
    const Ingress = page.getByRole('heading', { name: '监听端口' });
    await expect(Traffic).toBeVisible();
    await expect(Connections).toBeVisible();
    expect((await Traffic.boundingBox())!.y).toBeLessThan((await Connections.boundingBox())!.y);
    expect((await Connections.boundingBox())!.y).toBeLessThan((await Ingress.boundingBox())!.y);
});

test('端口趋势随选择更新，缺测连接不作为完整总数', async ({ page }) => {
    await page.goto('/ingresses?source=demo');
    await expect(page.getByText('仅 1 / 3 个监听项提供连接数')).toBeVisible();
    await page.getByRole('button', { name: /tcp-main/ }).click();
    await expect(page.getByRole('region', { name: 'tcp-main 端口趋势', exact: true })).toBeVisible();
    await page.getByRole('button', { name: /UDP 1080 udp-main/ }).click();
    await expect(page.getByRole('region', { name: 'udp-main 端口趋势', exact: true })).toBeVisible();
    await expect(page).toHaveURL(/ingress=udp-main/);
});

test('协议清单的选择更新详情并保留数据源上下文', async ({ page }) => {
    await page.goto('/protocols?source=demo');
    const Inspector = page.getByRole('region', { name: 'VLESS 协议趋势', exact: true });
    const Records = page.getByRole('list', { name: '协议记录' });
    await expect(Records.getByRole('listitem')).toHaveCount(4);
    await expect(Records.getByRole('listitem').filter({ hasText: 'VLESS' })).toContainText('TCP Session 可关联；QUIC admission 未关联');
    await page.getByRole('button', { name: /VLESS vless/ }).click();
    await expect(Inspector).toContainText('TCP Session 可关联；QUIC admission 未关联');
    await expect(Inspector.getByRole('heading', { name: 'VLESS', exact: true })).toBeVisible();
    await Inspector.getByRole('link', { name: '查看关联连接', exact: true }).click();
    await expect(page).toHaveURL(/sessions\?.*source=demo/);
    await expect(page).toHaveURL(/protocol=vless/);
});

test('账户与 Worker 详情提供关联会话入口', async ({ page }) => {
    await page.goto('/accounts?source=demo');
    await page.getByRole('button', { name: /northstar/ }).click();
    await page.getByRole('tab', { name: '关联 Session', exact: true }).click();
    await expect(page.getByText('已载入 2 条关联会话', { exact: true })).toBeVisible();
    await page.getByRole('link', { name: '查看会话', exact: true }).click();
    await expect(page).toHaveURL(/sessions\?.*account=acct-northstar/);
    await expect(page).toHaveURL(/source=demo/);
    await page.goto('/workers?source=demo');
    await page.getByRole('button', { name: /worker-01/ }).click();
    const WorkerDetail = page.getByRole('region', { name: 'Worker 详情', exact: true });
    await WorkerDetail.getByRole('tab', { name: /关联连接/ }).click();
    await expect(WorkerDetail.getByText(/已载入 \d+/)).toBeVisible();
    await WorkerDetail.getByRole('link', { name: 'session-1001', exact: true }).click();
    await expect(page).toHaveURL(/sessions\?.*worker=worker-01/);
    await expect(page).toHaveURL(/source=demo/);
});

test('配置长文档在编辑器内滚动并保持可编辑', async ({ page }) => {
    await page.goto('/configuration?source=demo');
    const Editor = page.getByRole('textbox', { name: '配置 JSON', exact: true });
    await expect(Editor).toBeVisible();
    await expect.poll(() => Editor.inputValue()).toContain('WorkerCount');
    const Dimensions = await Editor.evaluate(Element => ({
        height: Element.clientHeight,
        scrollHeight: Element.scrollHeight,
    }));
    expect(Dimensions.scrollHeight).toBeGreaterThan(Dimensions.height);
    expect(Dimensions.height).toBeLessThan(700);
    const Original = await Editor.inputValue();
    const Outline = page.getByRole('navigation', { name: '配置字段目录' });
    if (page.viewportSize()!.width < 768) {
        const List = Outline.getByRole('list', { name: '顶层字段' });
        const Row = await List.evaluate(Element => ({
            Height: Element.clientHeight,
            Width: Element.clientWidth,
            ScrollWidth: Element.scrollWidth,
        }));
        expect(Row.Height).toBeLessThan(48);
        expect(Row.ScrollWidth).toBeGreaterThan(Row.Width);
    }
    await Outline.getByRole('button', { name: /^Operations / }).press('Enter');
    await expect(Editor).toBeFocused();
    await expect.poll(() => Editor.evaluate(Element => {
        const Draft = Element as HTMLTextAreaElement;
        return Draft.value.slice(Draft.selectionStart, Draft.selectionEnd);
    })).toBe('"Operations"');
    expect(await Editor.evaluate(Element => Element.scrollTop)).toBeGreaterThan(0);
    await expect(Editor).toHaveValue(Original);
    await Editor.fill(Original.replace('"WorkerCount": 4', '"WorkerCount": 5'));
    await expect(page.getByText('未保存草稿', { exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: '应用配置', exact: true })).toHaveCount(0);
    await expect(page.getByRole('button', { name: '校验草稿', exact: true })).toBeEnabled();
});

test('Session 详情的连接路径随所选记录更新', async ({ page }) => {
    await page.goto('/sessions?source=demo&view=list');
    await page.getByRole('button', { name: 'session-1001', exact: true }).click();
    const Path = page.getByRole('region', { name: '连接路径' });
    await expect(Path).toContainText('VLESS');
    await expect(Path).toContainText('203.0.113.18:443');
    await page.getByRole('button', { name: '返回连接列表', exact: true }).click();
    const Ranked = page.getByRole('region', { name: '连接传输量排行', exact: true });
    await expect(Ranked).toHaveCount(0);
    await page.getByRole('button', { name: '显示统计', exact: true }).click();
    await expect(Ranked.getByRole('button').first()).toHaveAccessibleName(/查看 session-1001/);
    await Ranked.getByRole('button', { name: /^查看 session-1002/ }).click();
    await expect(Path).toContainText('Trojan');
    await expect(Path).toContainText('192.0.2.41:8443');
});

test('组内搜索只筛选当前组成员', async ({ page }) => {
    await page.goto('/user-groups?source=demo&group=group-core&mobile_view=detail');
    const Search = page.getByRole('textbox', { name: '搜索组内账户' });
    await Search.fill('not-a-member');
    await expect(page.getByText('当前范围没有成员')).toBeVisible();
    await Search.clear();
    await expect(page.getByRole('link', { name: 'northstar', exact: true })).toBeVisible();
});

test('资源分配范围按 Worker 展开并保留说明', async ({ page }) => {
    await page.goto('/resources?source=demo');
    const Range = page
        .locator('summary')
        .filter({ hasText: (page.viewportSize()?.width ?? 0) < 768 ? '调用次数与范围' : /^范围$/ })
        .filter({ visible: true })
        .first();
    await Range.click();
    await expect(Range.locator('..')).toContainText('WorkerResources');
});
