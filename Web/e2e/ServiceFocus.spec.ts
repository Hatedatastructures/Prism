/** @file 按类型筛选、同一窗口的对照读数与主动排序反馈。 */
import { expect, test } from '@playwright/test';

test('协议流量图例与清单按类型联动，筛选保留检索、区间和全局分母', async ({ page }) => {
    await page.goto('/protocols?source=demo&range=1h');
    const Summary = page.getByRole('group', { name: '各类型累计流量占比' });
    const Vless = Summary.getByRole('link', { name: /VLESS/ });
    const Rows = page.getByRole('list', { name: '协议记录' }).getByRole('listitem');
    await expect(Rows).toHaveCount(4);
    await page.getByRole('textbox', { name: '搜索协议' }).fill('vle');
    await Vless.focus();
    await expect(Summary.locator('.protocol-dial strong')).toHaveText('43.2%');
    await Vless.press('Enter');
    await expect(Vless).toHaveAttribute('aria-current', 'true');
    expect(Object.fromEntries(new URL(page.url()).searchParams)).toMatchObject({
        range: '1h', source: 'demo', protocol_type: 'vless', protocol_q: 'vle',
    });
    await page.getByRole('textbox', { name: '搜索协议' }).clear();
    await expect(Rows).toHaveCount(1);
    await expect(Rows.locator('.protocol-heading strong')).toHaveText('VLESS');
    await expect(Summary.locator('b')).toHaveText(['43.2%', '37.5%', '12.4%', '6.9%']);
    await page.reload();
    await expect(Rows).toHaveCount(1);
    await page.getByRole('link', { name: '清除类型筛选' }).click();
    await expect(Rows).toHaveCount(4);
    expect(new URL(page.url()).searchParams.has('protocol_type')).toBe(false);
    await expect(page.getByRole('dialog')).toHaveCount(0);
});

test('对照采样时刻联动协议速率和延迟，累计量不变且可用 Esc 回到最新', async ({ page }) => {
    await page.goto('/protocols?source=demo&range=15m');
    const Slider = page.getByRole('slider', { name: '对照采样时刻' });
    const Rates = page.locator('.protocol-row .protocol-rates');
    const Delay = page.locator('.protocol-row .protocol-latency');
    const Amounts = page.locator('.protocol-row .protocol-total-bytes');
    await expect(Slider).toHaveAttribute('aria-valuetext', '最新窗口');
    const Latest = await Rates.allTextContents();
    const LastDelay = await Delay.allTextContents();
    const Snapshot = await Amounts.allTextContents();
    await Slider.press('Home');
    await expect(Slider).not.toHaveAttribute('aria-valuetext', '最新窗口');
    await expect(page.locator('.protocol-plot i')).toHaveCount(4);
    expect(await Rates.allTextContents()).not.toEqual(Latest);
    expect(await Delay.allTextContents()).not.toEqual(LastDelay);
    expect(await Amounts.allTextContents()).toEqual(Snapshot);
    await Slider.press('Escape');
    await expect(Slider).toBeFocused();
    await expect(Slider).toHaveAttribute('aria-valuetext', '最新窗口');
    await expect(page.locator('.protocol-plot i')).toHaveCount(0);
    expect(await Rates.allTextContents()).toEqual(Latest);
    expect(await Delay.allTextContents()).toEqual(LastDelay);
    await Slider.press('ArrowLeft');
    await page.getByRole('button', { name: '回到最新窗口' }).click();
    await expect(Slider).toHaveAttribute('aria-valuetext', '最新窗口');
});

test('线程卡区分 CPU 与流量占比，缩减动态效果时排序不播放位移动画', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('/workers?source=demo');
    const Tiles = page.locator('.worker-tile');
    await expect(Tiles.first().locator('.worker-cpu')).toContainText('64.0%');
    await expect(Tiles.first().locator('.worker-share b')).toHaveText('55.1%');
    await expect(Tiles.last().locator('.worker-cpu')).toContainText('—');
    await expect(Tiles.last().locator('.worker-cpu svg')).toHaveCount(0);
    await expect(Tiles.last().locator('.thread-load-bar i')).toHaveCount(0);
    await expect(Tiles.first().locator('.thread-load-bar i')).toHaveAttribute('style', /64%/);
    const Summary = page.getByRole('group', { name: 'Worker 当前汇总' });
    await expect(Summary.locator('dd').first()).toHaveText('3 / 4');
    await expect(Summary.locator('dd').nth(1)).toContainText('82.0%');
    const Values = await Summary.innerText();
    await page.getByRole('combobox', { name: '线程排序' }).click();
    await page.getByRole('option', { name: 'CPU 占用优先' }).click();
    await expect(Tiles.first()).toContainText('worker-03');
    expect(await page.locator('.worker-grid li').evaluateAll(Nodes => Nodes.flatMap(Node => Node.getAnimations()).length)).toBe(0);
    await page.getByRole('button', { name: /^排空中/ }).click();
    await expect(Tiles).toHaveCount(1);
    expect(await Summary.innerText()).toBe(Values);
    await Tiles.first().press('Enter');
    await expect(page.getByRole('dialog').locator('.drawer-measures')).toContainText('累计命令失败');
    await page.keyboard.press('Escape');
    await expect(Tiles.first()).toBeFocused();
});

test('线程 CPU 诊断可直接打开，换线程后不沿用上个线程的读数', async ({ page }) => {
    await page.goto('/workers?source=demo');
    await page.getByRole('button', { name: /worker-01/ }).click();
    const Drawer = page.getByRole('dialog', { name: '线程诊断' });
    const Cpu = Drawer.getByRole('button', { name: '查看线程 CPU 趋势' });
    await Cpu.click();
    const Plot = Drawer.getByRole('region', { name: '线程 CPU 采样' });
    await expect(Plot).toContainText('最高 64%');
    await Drawer.getByRole('button', { name: '刷新快照' }).click();
    await expect(Plot.getByRole('group', { name: /线程 CPU 占用/ })).toBeVisible();
    await Drawer.getByRole('button', { name: '下一项' }).click();
    await expect(Drawer.getByRole('heading', { name: 'worker-02' })).toBeVisible();
    await Cpu.click();
    await expect(Plot).toContainText('1 个有效读数');
    await expect(Plot).toContainText('最高 41%');
    await expect(Plot).not.toContainText('64%');
    await expect(Plot.locator('.time-series-chart')).toHaveCount(0);
});

test('资源页分别显示进程、工作线程和合计的 PMR 范围，切换指标保留范围', async ({ page }) => {
    await page.goto('/resources?source=demo');
    const Range = page.getByRole('group', { name: 'PMR 分配器范围' });
    const Values = page.getByRole('group', { name: '采样点读数' });
    await expect(Values).toContainText('进程 PMR 请求量');
    await Range.getByRole('button', { name: '工作线程' }).click();
    await expect(Values).toContainText('工作线程 PMR 请求量');
    await Range.getByRole('button', { name: '合计' }).click();
    await expect(Values).toContainText('PMR 总请求量');
    await page.getByRole('tab', { name: 'PMR 次数 / 秒' }).click();
    await expect(Range.getByRole('button', { name: '合计' })).toHaveAttribute('aria-pressed', 'true');
});
