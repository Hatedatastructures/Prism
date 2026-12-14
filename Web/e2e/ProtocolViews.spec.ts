/** @file 协议图表、清单、跨协议采样预览和窄屏布局。 */
import { expect, test } from '@playwright/test';

test('协议清单与图表共用筛选、排序、选择和时间范围', async ({ page }) => {
    await page.goto('/protocols?source=demo&range=1h');
    const List = page.getByRole('button', { name: '清单视图', exact: true });
    const Grid = page.getByRole('button', { name: '图表视图', exact: true });
    const Rows = page.getByRole('list', { name: '协议记录' });
    const Search = page.getByRole('textbox', { name: '搜索协议' });
    const Order = page.getByRole('combobox', { name: '协议排序' });
    await expect(Grid).toHaveAttribute('aria-pressed', 'true');
    await Order.click();
    await page.getByRole('option', { name: '累计流量' }).click();
    await List.press('Enter');
    await expect(List).toHaveAttribute('aria-pressed', 'true');
    await expect(Rows.locator('.protocol-heading strong')).toHaveText(['VLESS', 'Trojan', 'Shadowsocks', 'SOCKS5']);
    if (await Order.isVisible()) await page.getByRole('button', { name: '改为从低到高' }).click();
    else await page.getByRole('button', { name: '按累计流量排序' }).click();
    await expect(Rows.locator('.protocol-heading strong')).toHaveText(['SOCKS5', 'Shadowsocks', 'Trojan', 'VLESS']);
    await Search.fill('vless');
    await expect(Rows.getByRole('listitem')).toHaveCount(1);
    await expect(page.getByRole('dialog')).toHaveCount(0);
    expect(Object.fromEntries(new URL(page.url()).searchParams)).toMatchObject({
        protocol_layout: 'list', protocol_q: 'vless', source: 'demo', range: '1h',
    });
    await page.reload();
    await expect(List).toHaveAttribute('aria-pressed', 'true');
    const Item = Rows.getByRole('button', { name: /VLESS vless/ });
    await Item.press('Enter');
    await expect(page.getByRole('dialog', { name: '协议诊断' })).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(Item).toBeFocused();
    await Grid.click();
    await expect(Grid).toHaveAttribute('aria-pressed', 'true');
    await expect(Search).toHaveValue('vless');
    expect(new URL(page.url()).searchParams.has('protocol_layout')).toBe(false);
});

test('协议曲线悬停联动两方向的采样点，不改变顺序或覆盖固定读数', async ({ page }) => {
    await page.goto('/protocols?source=demo&range=15m');
    const Slider = page.getByRole('slider', { name: '对照采样时刻' });
    const Plots = page.locator('.protocol-plot');
    const Names = page.locator('.protocol-heading strong');
    await expect(Slider).toHaveAttribute('aria-valuetext', '最新窗口');
    await page.getByRole('combobox', { name: '协议排序' }).click();
    await page.getByRole('option', { name: '准入 P95' }).click();
    const Initial = await Names.allTextContents();
    await Plots.first().hover({ position: { x: 16, y: 24 } });
    await expect(Slider).not.toHaveAttribute('aria-valuetext', '最新窗口');
    await expect(Plots.locator('[data-direction="Down"]')).toHaveCount(4);
    await expect(Plots.locator('[data-direction="Up"]')).toHaveCount(4);
    const Points = await Plots.evaluateAll(Charts => Charts.map(Chart => {
        const Line = Chart.querySelector('i')!.getBoundingClientRect();
        return [...Chart.querySelectorAll('[data-direction]')].every(Node => {
            const Box = Node.getBoundingClientRect();
            return Math.abs(Box.x + Box.width / 2 - Line.x) < 1;
        });
    }));
    expect(Points.every(Boolean)).toBe(true);
    const Marks = await Plots.locator('i').evaluateAll(Items => Items.map(Item => Item.style.left));
    expect(new Set(Marks).size).toBe(1);
    expect(await Names.allTextContents()).toEqual(Initial);
    await page.getByRole('heading', { name: '协议与配置' }).hover();
    await expect(Slider).toHaveAttribute('aria-valuetext', '最新窗口');
    await Slider.press('ArrowLeft');
    const Fixed = await Slider.getAttribute('aria-valuetext');
    await Plots.first().hover({ position: { x: 32, y: 25 } });
    await expect(Slider).toHaveAttribute('aria-valuetext', Fixed!);
    await Slider.press('Escape');
    await expect(Plots.locator('i')).toHaveCount(0);
    await expect(page.getByRole('dialog')).toHaveCount(0);
});

test('协议筛选到单条时展开图表，保留固定采样和原刻度', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('/protocols?source=demo');
    const Card = page.locator('.protocol-row').filter({ has: page.getByRole('button', { name: /VLESS vless/ }) });
    const Line = Card.locator('.is-down path[stroke]');
    await expect(Line).toHaveCount(1);
    const Shape = await Line.getAttribute('d');
    const Slider = page.getByRole('slider', { name: '对照采样时刻' });
    await Slider.press('Home');
    const Time = await Slider.getAttribute('aria-valuetext');
    await page.getByRole('link', { name: /^VLESS / }).click();
    await expect(page.locator('.protocol-row')).toHaveCount(1);
    expect(await Card.evaluate(Node => Node.clientWidth >= Node.parentElement!.clientWidth - 2)).toBe(true);
    await expect(Line).toHaveAttribute('d', Shape!);
    await page.getByRole('button', { name: '清单视图', exact: true }).click();
    await expect(Slider).toHaveAttribute('aria-valuetext', Time!);
    await expect(Card.locator('.protocol-plot [data-direction]')).toHaveCount(2);
    await page.getByRole('link', { name: '清除类型筛选' }).click();
    await expect(page.locator('.protocol-row')).toHaveCount(4);
    await expect(Slider).toHaveAttribute('aria-valuetext', Time!);
    await expect(page.locator('.protocol-layout button[aria-pressed="true"]')).toHaveAccessibleName('清单视图');
    expect(await page.locator('.protocol-layout').evaluate(Node => {
        const Value = getComputedStyle(Node, '::before').transitionDuration;
        return parseFloat(Value) * (Value.endsWith('ms') ? 1 : 1000);
    })).toBeLessThan(1);
});

test('协议缩减动画时跨越窄屏与侧栏断点，每一帧的速率和累计量都分开', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('/protocols?source=demo');
    await expect(page.locator('.protocol-spark')).toHaveCount(4);
    await page.evaluate(() => document.fonts.ready);
    await page.setViewportSize({ width: 1440, height: 900 });
    for (const Width of [390, 767, 768, 1023, 1024, 1023, 1024, 1279, 1280, 320]) {
        // 在调整视口之前订阅第一帧，避免只测到过渡结束后的静态位置。
        const Monitor = await page.evaluateHandle(() => {
            const Result: number[] = [];
            const Record = (Frame: number) => {
                for (const Row of document.querySelectorAll('.protocol-row')) {
                    const Rates = Row.querySelector('.protocol-rates')!.getBoundingClientRect();
                    const Total = Row.querySelector('.protocol-total-bytes')!.getBoundingClientRect();
                    if (Math.min(Rates.bottom, Total.bottom) > Math.max(Rates.top, Total.top) &&
                        Math.min(Rates.right, Total.right) > Math.max(Rates.left, Total.left))
                        Result.push(Frame);
                }
            };
            const Frames = new Promise<number[]>(Resolve => {
                let Frame = 0;
                function Inspect() {
                    Record(Frame++);
                    if (Frame === 4) Resolve(Result);
                    else requestAnimationFrame(Inspect);
                }
                window.addEventListener('resize', Inspect, { once: true });
            });
            return { Frames };
        });
        await page.setViewportSize({ width: Width, height: 900 });
        const Collisions = await Monitor.evaluate(Probe => Probe.Frames);
        await Monitor.dispose();
        expect(Collisions, `视口宽度 ${Width}px`).toEqual([]);
    }
});

test('协议按跨日区间和长名称筛选时，悬停前后图表与控件不移动', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto('/protocols?source=demo&range=7d&protocol_type=shadowsocks');
    await page.getByRole('button', { name: '展开侧栏', exact: true }).click();
    await page.getByRole('combobox', { name: '协议排序' }).click();
    await page.getByRole('option', { name: '累计流量' }).click();
    const Slider = page.getByRole('slider', { name: '对照采样时刻' });
    const Plot = page.locator('.protocol-plot');
    await expect(Plot).toBeVisible();
    await page.evaluate(() => document.fonts.ready);
    for (const Width of [1280, 1000, 390]) {
        await page.setViewportSize({ width: Width, height: 800 });
        await page.getByRole('heading', { name: '协议与配置' }).hover();
        await expect(Slider).toHaveAttribute('aria-valuetext', '最新窗口');
        const Positions = () => page.locator('.protocol-plot, .protocol-cursor input, .protocol-layout').evaluateAll(
            Nodes => Nodes.map(Node => {
                const Rect = Node.getBoundingClientRect();
                return [Rect.x + scrollX, Rect.y + scrollY, Rect.width, Rect.height].map(Math.round);
            }),
        );
        const Before = await Positions();
        await Plot.hover({ position: { x: 80, y: 6 } });
        await expect(Slider).toHaveAttribute('aria-valuetext', /\d{4}.*\d{2}:\d{2}:\d{2}/);
        expect(await Positions()).toEqual(Before);
    }
});

test('协议图表与清单在全部宽度保留读数且没有重叠', async ({ page }) => {
    const Width = page.viewportSize()!.width;
    await page.goto('/protocols?source=demo');
    await expect(page.locator('.protocol-spark')).toHaveCount(4);
    await page.evaluate(() => document.fonts.ready);
    for (const Layout of ['图表视图', '清单视图']) {
        const Change = page.getByRole('button', { name: Layout, exact: true });
        await Change.click();
        await expect(Change).toHaveAttribute('aria-pressed', 'true');
        await expect(page.locator('.protocol-spark')).toHaveCount(4);
        const Checks = await page.locator('.protocol-row').evaluateAll(Rows => Rows.map(Row => {
            const Bounds = Row.getBoundingClientRect();
            const Values = [...Row.querySelectorAll<HTMLElement>(
                '.protocol-name, .protocol-preview, .protocol-rates, .protocol-total-bytes, .protocol-latency, .protocol-events, .protocol-active, .protocol-bindings',
            )].map(Node => Node.getBoundingClientRect());
            const Inside = Values.every(Rect => Rect.width > 0 && Rect.height > 0 &&
                Rect.left >= Bounds.left - 1 && Rect.right <= Bounds.right + 1 && Rect.bottom <= Bounds.bottom + 1);
            const Overlap = Values.some((A, Index) => Values.slice(Index + 1).some(B =>
                Math.min(A.right, B.right) - Math.max(A.left, B.left) > 1 &&
                Math.min(A.bottom, B.bottom) - Math.max(A.top, B.top) > 1));
            return { Inside, Overlap, Bottom: Bounds.bottom };
        }));
        expect(Checks.every(Row => Row.Inside && !Row.Overlap), JSON.stringify(Checks)).toBe(true);
        if ([1280, 1440].includes(Width)) expect(Checks.at(-1)!.Bottom).toBeLessThanOrEqual(page.viewportSize()!.height);
        expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(Width);
    }
});
