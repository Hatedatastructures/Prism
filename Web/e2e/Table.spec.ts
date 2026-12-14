import { expect, test, type Locator, type Page } from '@playwright/test';

const HintText = '左右滑动表格，或聚焦后使用方向键查看其余字段。';

test.beforeEach(async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
});

test('账户 Session 摘要只有一个横向滚动区域，Tab 与方向键实际移动表格', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 1000 });
    await page.goto('/accounts?source=demo&account=acct-northstar');
    await page.getByRole('tab', { name: '关联 Session', exact: true }).click();
    const Table = page.getByRole('table', { name: '账户关联 Session 摘要', exact: true });
    await expect(Table.getByRole('row')).toHaveCount(3);
    const Scroller = page.getByRole('region', { name: '账户关联 Session 摘要，可横向滚动', exact: true });
    const Shell = Scroller.locator('..');
    await ExpectOverflowOwner(Table, Scroller);
    await ExpectEdges(Shell, false, true);

    await page
        .getByRole('region', { name: '账户当前关联 Session', exact: true })
        .getByRole('link', { name: '查看会话', exact: true })
        .focus();
    await page.keyboard.press('Tab');
    await expect(Scroller).toBeFocused();
    await PressScrollKey(Scroller, 'ArrowRight');
    await expect.poll(() => Scroller.evaluate(Element => Element.scrollLeft)).toBeGreaterThan(1);
    await expect(Scroller).toBeFocused();
    await ExpectEdges(Shell, true, true);

    const BeforeLeft = await Scroller.evaluate(Element => Element.scrollLeft);
    await PressScrollKey(Scroller, 'ArrowLeft');
    await expect.poll(() => Scroller.evaluate(Element => Element.scrollLeft)).toBeLessThan(BeforeLeft);
    await expect(Scroller).toBeFocused();
    await Scroller.evaluate(Element => {
        Element.scrollLeft = (Element.scrollWidth - Element.clientWidth) / 2;
    });
    await ExpectEdges(Shell, true, true);
    await Scroller.evaluate(Element => {
        Element.scrollLeft = Element.scrollWidth;
    });
    await ExpectEdges(Shell, true, false);
    await Scroller.evaluate(Element => {
        Element.scrollLeft = 0;
    });
    await ExpectEdges(Shell, false, true);
    await ExpectHintPlacement(page, Scroller, false);
    await ExpectNoPageOverflow(page);
});

test('用户组成员按真实溢出添加提示和 Tab 入口，宽度足够时撤销提示与入口', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 1000 });
    await page.goto('/user-groups?source=demo&group=group-core');
    const Table = page.getByRole('table', { name: '用户组成员', exact: true });
    const Scroller = page.getByRole('region', { name: '用户组成员，可横向滚动', exact: true });
    const Search = page.getByRole('textbox', { name: '搜索组内账户', exact: true });
    const Shell = Scroller.locator('..');
    await expect(Table.getByRole('link', { name: 'northstar', exact: true })).toBeVisible();
    await ExpectOverflowOwner(Table, Scroller);
    await Search.focus();
    await page.keyboard.press('Tab');
    await expect(Scroller).toBeFocused();
    await ExpectHintPlacement(page, Scroller, false);
    await ExpectNoPageOverflow(page);

    const HintId = await Scroller.getAttribute('aria-describedby');
    await page.setViewportSize({ width: 1920, height: 1000 });
    await expect
        .poll(() => Scroller.evaluate(Element => Element.scrollWidth - Element.clientWidth))
        .toBeLessThanOrEqual(1);
    await expect(Scroller).not.toHaveAttribute('tabindex');
    await expect(Scroller).not.toHaveAttribute('aria-describedby');
    await expect(page.locator(`[id="${HintId}"]`)).toHaveCount(0);
    await ExpectEdges(Shell, false, false);
    await Search.focus();
    await page.keyboard.press('Tab');
    await expect(Table.getByRole('link').first()).toBeFocused();
    await expect(Scroller).not.toBeFocused();
    await ExpectNoPageOverflow(page);

    await page.setViewportSize({ width: 390, height: 1000 });
    await ExpectOverflowOwner(Table, Scroller);
    await ExpectEdges(Shell, false, true);
    await ExpectHintPlacement(page, Scroller, false);
    await ExpectNoPageOverflow(page);
});

test('配置差异正常换行时不虚报横向溢出，保留全部列与准确前后值', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 1000 });
    await page.goto('/configuration?source=demo');
    const Editor = page.getByRole('textbox', { name: '配置 JSON', exact: true });
    await expect.poll(() => Editor.inputValue()).toContain('"WorkerCount": 4');
    await Editor.fill((await Editor.inputValue()).replace('"WorkerCount": 4', '"WorkerCount": 5'));
    await page.getByRole('button', { name: '查看差异', exact: true }).click();
    const Table = page.getByRole('table', { name: '配置变更差异', exact: true });
    const ChangedField = Table.getByRole('row')
        .filter({ has: page.getByRole('cell', { name: '$.Runtime.WorkerCount', exact: true }) });
    await expect(ChangedField.locator('pre')).toHaveText(['4', '5']);
    const Scroller = page.getByRole('region', {
        name: '配置变更差异，可横向滚动查看之前与之后',
        exact: true,
    });
    await expect(Scroller).toHaveAttribute('data-slot', 'table-container');
    await expect
        .poll(() => Scroller.evaluate(Element => Element.scrollWidth - Element.clientWidth))
        .toBeLessThanOrEqual(1);
    await expect(Scroller).not.toHaveAttribute('tabindex');
    await expect(Scroller).not.toHaveAttribute('aria-describedby');
    await expect(Scroller.locator('..').locator('..').getByText(HintText, { exact: true })).toHaveCount(0);
    await ExpectEdges(Scroller.locator('..'), false, false);
    await ExpectScrollOwners(Table, 0);
    const Bounds = await Scroller.boundingBox();
    expect(Bounds).not.toBeNull();
    const Columns = await Table.getByRole('columnheader').evaluateAll(Elements =>
        Elements.map(Element => {
            const Value = Element.getBoundingClientRect();
            return { Left: Value.left, Right: Value.right };
        }),
    );
    expect(Columns).toHaveLength(3);
    for (const Column of Columns) {
        expect(Column.Left).toBeGreaterThanOrEqual(Bounds!.x - 1);
        expect(Column.Right).toBeLessThanOrEqual(Bounds!.x + Bounds!.width + 1);
    }
    await ExpectNoPageOverflow(page);
});

test('390px 提示独立于表格阴影，320px 实际换行后仍不扩大阴影区域', async ({ page }, TestInfo) => {
    await page.setViewportSize({ width: 390, height: 1000 });
    await page.goto('/accounts?source=demo&account=acct-northstar');
    await page.getByRole('tab', { name: '关联 Session', exact: true }).click();
    const Table = page.getByRole('table', { name: '账户关联 Session 摘要', exact: true });
    const Scroller = page.getByRole('region', { name: '账户关联 Session 摘要，可横向滚动', exact: true });
    await ExpectOverflowOwner(Table, Scroller);
    await ExpectHintPlacement(page, Scroller, false);
    await Scroller.scrollIntoViewIfNeeded();
    await page.screenshot({ path: TestInfo.outputPath('account-table-hint-390.png'), fullPage: true });
    await ExpectNoPageOverflow(page);

    await page.setViewportSize({ width: 320, height: 1000 });
    await ExpectOverflowOwner(Table, Scroller);
    await ExpectHintPlacement(page, Scroller, true);
    await Scroller.scrollIntoViewIfNeeded();
    await page.screenshot({
        path: TestInfo.outputPath('account-table-hint-wrapped-320.png'),
        fullPage: true,
    });
    await ExpectNoPageOverflow(page);
});

async function PressScrollKey(Scroller: Locator, Key: 'ArrowLeft' | 'ArrowRight'): Promise<void> {
    await Promise.all([
        Scroller.evaluate(
            Element =>
                new Promise<void>(Resolve => {
                    Element.addEventListener('scrollend', () => Resolve(), { once: true });
                }),
        ),
        Scroller.press(Key),
    ]);
}

async function ExpectOverflowOwner(Table: Locator, Scroller: Locator): Promise<void> {
    await expect(Table).toBeVisible();
    await expect(Scroller).toBeVisible();
    await expect(Scroller).toHaveAttribute('data-slot', 'table-container');
    await expect(Scroller).toHaveAttribute('tabindex', '0');
    await expect(Scroller).toHaveAccessibleDescription(HintText);
    await expect
        .poll(() => Scroller.evaluate(Element => Element.scrollWidth - Element.clientWidth))
        .toBeGreaterThan(1);
    await ExpectScrollOwners(Table, 1);
}

async function ExpectScrollOwners(Table: Locator, Count: 0 | 1): Promise<void> {
    const Owners = await Table.evaluate(Element => {
        const Values: Array<{ Slot: string | null; Width: number; ScrollWidth: number }> = [];
        for (let Current = Element.parentElement; Current; Current = Current.parentElement) {
            const OverflowX = getComputedStyle(Current).overflowX;
            if (
                ['auto', 'scroll', 'hidden'].includes(OverflowX) &&
                Current.scrollWidth - Current.clientWidth > 1
            ) {
                Values.push({
                    Slot: Current.getAttribute('data-slot'),
                    Width: Current.clientWidth,
                    ScrollWidth: Current.scrollWidth,
                });
            }
        }
        return Values;
    });
    expect(Owners).toHaveLength(Count);
    if (Count === 1) expect(Owners[0]!.Slot).toBe('table-container');
    const NestedOwners = await Table.locator('*').evaluateAll(
        Elements =>
            Elements.filter(
                Element =>
                    ['auto', 'scroll', 'hidden'].includes(getComputedStyle(Element).overflowX) &&
                    Element.scrollWidth - Element.clientWidth > 1,
            ).length,
    );
    expect(NestedOwners).toBe(0);
}

async function ExpectEdges(Shell: Locator, Left: boolean, Right: boolean): Promise<void> {
    await expect(Shell).toHaveClass(/table-scroll-shell/);
    await expect(Shell).toHaveAttribute('data-can-scroll-left', String(Left));
    await expect(Shell).toHaveAttribute('data-can-scroll-right', String(Right));
    await expect
        .poll(() => Shell.evaluate(Element => parseFloat(getComputedStyle(Element, '::before').opacity)))
        .toBe(Left ? 1 : 0);
    await expect
        .poll(() => Shell.evaluate(Element => parseFloat(getComputedStyle(Element, '::after').opacity)))
        .toBe(Right ? 1 : 0);
}

async function ExpectHintPlacement(PageValue: Page, Scroller: Locator, Wrapped: boolean): Promise<void> {
    await PageValue.evaluate(() => document.fonts.ready);
    const HintId = await Scroller.getAttribute('aria-describedby');
    expect(HintId).toBeTruthy();
    const Hint = PageValue.locator(`[id="${HintId}"]`);
    const Shell = Scroller.locator('..');
    await expect(Hint).toBeVisible();
    await expect(Hint).toHaveText(HintText);
    const HintBounds = await Hint.boundingBox();
    const ShellBounds = await Shell.boundingBox();
    const ScrollerBounds = await Scroller.boundingBox();
    expect(HintBounds).not.toBeNull();
    expect(ShellBounds).not.toBeNull();
    expect(ScrollerBounds).not.toBeNull();
    expect(HintBounds!.y).toBeGreaterThanOrEqual(ShellBounds!.y + ShellBounds!.height + 1);
    expect(Math.abs(ShellBounds!.height - ScrollerBounds!.height)).toBeLessThanOrEqual(1);
    expect(Math.abs(ShellBounds!.width - ScrollerBounds!.width)).toBeLessThanOrEqual(1);
    expect(HintBounds!.x).toBeGreaterThanOrEqual(ShellBounds!.x - 1);
    expect(HintBounds!.x + HintBounds!.width).toBeLessThanOrEqual(ShellBounds!.x + ShellBounds!.width + 1);
    expect(
        await Shell.evaluate((Element, Id) => Element.contains(document.getElementById(Id!)), HintId),
    ).toBe(false);
    const Text = await Hint.evaluate(Element => {
        const RangeValue = document.createRange();
        RangeValue.selectNodeContents(Element);
        const Lines = new Set(
            Array.from(RangeValue.getClientRects())
                .filter(Rect => Rect.width > 0)
                .map(Rect => Math.round(Rect.top)),
        );
        return {
            Lines: Lines.size,
            WhiteSpace: getComputedStyle(Element).whiteSpace,
            Overflow: Element.scrollWidth - Element.clientWidth,
        };
    });
    expect(Text.WhiteSpace).toBe('normal');
    expect(Text.Overflow).toBeLessThanOrEqual(1);
    if (Wrapped) expect(Text.Lines).toBeGreaterThanOrEqual(2);
}

async function ExpectNoPageOverflow(PageValue: Page): Promise<void> {
    const Overflow = await PageValue.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(Overflow).toBeLessThanOrEqual(1);
}
