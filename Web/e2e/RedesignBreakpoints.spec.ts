import { expect, test, type Locator, type Page } from '@playwright/test';
import { RecordRows, Records } from './Presentation';

const Widths = [767, 768, 1023, 1024, 1279, 1280] as const;
const Pages = [
    ['/', '运行概览'], ['/workers', '工作线程'], ['/accounts', '代理账户'],
    ['/user-groups', '用户组'], ['/sessions', '连接'], ['/events', '事件流'],
    ['/ingresses', '代理入口'], ['/protocols', '协议'], ['/resources', '资源分析'],
    ['/configuration', '配置'], ['/operations', '操作中心'],
] as const;
const Directories = [
    {
        Path: '/accounts', Name: '账户', List: '账户列表', Select: /^blue-hour acct-blue-hour$/,
        Title: 'blue-hour', Parameter: 'account', Identity: 'acct-blue-hour', Back: '返回账户目录',
    },
    {
        Path: '/user-groups', Name: '用户组', List: '用户组列表', Select: /标准用户/,
        Title: '标准用户', Parameter: 'group', Identity: 'group-standard', Back: '返回分组目录',
    },
    {
        Path: '/operations', Name: '操作', List: '操作列表', Select: /^排空 Worker op-6399$/,
        Title: '排空 Worker', Parameter: 'operation', Identity: 'op-6399', Back: '返回操作目录',
    },
] as const;

test.beforeEach(async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
});

for (const Width of Widths) {
    test(`${Width}px：11 个路由只有一个主内容区且不产生整页横向滚动`, async ({ page }) => {
        await page.setViewportSize({ width: Width, height: 1000 });
        for (const [Path, Title] of Pages) {
            await test.step(Path, async () => {
                await page.goto(`${Path}?source=demo`);
                const Main = page.getByRole('main');
                await expect(page.locator('main, [role="main"]')).toHaveCount(1);
                await expect(Main).toHaveAttribute('id', 'main-content');
                await expect(Main.getByRole('heading', { level: 1 })).toHaveText(Title);
                await ExpectNoPageOverflow(page);
            });
        }
    });

    test(`${Width}px：导航在 1024px 边界切换抽屉并恢复焦点`, async ({ page }) => {
        await page.setViewportSize({ width: Width, height: 1000 });
        await page.goto('/accounts?source=demo');
        const Trigger = page.getByRole('button', { name: '展开或收起导航', exact: true });
        const Navigation = page.getByRole('navigation', { name: '主导航', exact: true });
        const Drawer = page.getByRole('dialog', { name: '主导航', exact: true });
        await expect(Trigger).toBeVisible();

        if (Width < 1024) {
            await expect(Navigation).toHaveCount(0);
            await expect(Trigger).toHaveAttribute('aria-expanded', 'false');
            await Trigger.click();
            await expect(Drawer).toBeVisible();
            await expect(Drawer).toHaveAttribute('aria-modal', 'true');
            await expect(Navigation.getByRole('link', { name: '运行概览', exact: true })).toBeVisible();
            await expect(page.locator('[data-sidebar="trigger"]')).toHaveAttribute('aria-expanded', 'true');
            const DrawerBounds = await Bounds(Drawer);
            expect(DrawerBounds.width).toBeGreaterThanOrEqual(240);
            expect(DrawerBounds.x + DrawerBounds.width).toBeLessThan(Width);
            await page.keyboard.press('Escape');
            await expect(Drawer).toBeHidden();
            await expect(Trigger).toBeFocused();
            await expect(Trigger).toHaveAttribute('aria-expanded', 'false');
        } else {
            await expect(Navigation).toBeVisible();
            await expect(Drawer).toHaveCount(0);
            await expect(Trigger).toHaveAttribute('aria-expanded', 'true');
            const NavigationBounds = await Bounds(Navigation);
            const MainBounds = await Bounds(page.getByRole('main'));
            expect(NavigationBounds.x + NavigationBounds.width).toBeLessThanOrEqual(MainBounds.x + 1);
            await Trigger.click();
            await expect(Trigger).toHaveAttribute('aria-expanded', 'false');
            await expect(Navigation).toBeVisible();
            await expect(Drawer).toHaveCount(0);
            await Trigger.click();
            await expect(Trigger).toHaveAttribute('aria-expanded', 'true');
        }
        await ExpectNoPageOverflow(page);
    });

    for (const DirectoryCase of Directories) {
        test(`${Width}px：${DirectoryCase.Name}目录按 768px 切换、1280px 使用 288px 目录分栏`, async ({ page }) => {
            await page.setViewportSize({ width: Width, height: 1000 });
            await page.goto(`${DirectoryCase.Path}?source=demo`);
            const Directory = page.getByRole('region', { name: `${DirectoryCase.Name}目录`, exact: true });
            const Detail = page.getByRole('region', { name: `${DirectoryCase.Name}详情`, exact: true });
            const Entries = page.getByRole('list', { name: DirectoryCase.List, exact: true, includeHidden: true });
            const Select = Entries.getByRole('button', { name: DirectoryCase.Select, includeHidden: true });
            const Back = page.getByRole('button', { name: DirectoryCase.Back, exact: true });
            await expect(Directory).toBeVisible();
            await expect(RecordRows(Entries)).not.toHaveCount(0);
            if (Width < 768) await expect(Detail).toBeHidden();
            else await expect(Detail).toBeVisible();

            await Select.click();
            await expect(Detail.getByRole('heading', { level: 2, name: DirectoryCase.Title, exact: true })).toBeVisible();
            const Parameters = new URL(page.url()).searchParams;
            expect(Parameters.get(DirectoryCase.Parameter)).toBe(DirectoryCase.Identity);
            expect(Parameters.get('source')).toBe('demo');
            await expect(Select).toHaveAttribute('aria-pressed', 'true');
            if (DirectoryCase.Path === '/operations') {
                expect(Parameters.get('process')).toBe('PRISM-DEMO-01');
                expect(Parameters.get('incarnation')).toBe('demo-incarnation');
            }

            if (Width < 768) {
                await expect(Directory).toBeHidden();
                await expect(Back).toBeVisible();
                await expect(Back).toBeFocused();
                await Back.click();
                await expect(Directory).toBeVisible();
                await expect(Detail).toBeHidden();
                await expect(Directory).toBeFocused();
                await expect(Select).toHaveAttribute('aria-pressed', 'true');
                expect(new URL(page.url()).searchParams.get(DirectoryCase.Parameter)).toBe(DirectoryCase.Identity);
            } else {
                await expect(Directory).toBeVisible();
                await expect(Back).toBeHidden();
                await ExpectDirectoryPlacement(Directory, Detail, Width >= 1280, true);
            }
            await ExpectNoPageOverflow(page);
        });
    }

    test(`${Width}px：Session 未选择使用全宽，选中后仅在 1280px 开始分栏`, async ({ page }) => {
        await page.setViewportSize({ width: Width, height: 1000 });
        await page.goto('/sessions?source=demo');
        const Main = page.getByRole('main');
        const Directory = page.getByRole('region', { name: 'Session 连接列表', exact: true });
        const AnyDetail = page.getByRole('region', { name: /^Session .* 详情$/, includeHidden: true });
        const Entries = Records(page, 'Session 列表');
        const Select = Entries.getByRole('button', { name: 'session-1001', exact: true });
        await expect(Directory).toBeVisible();
        await expect(RecordRows(Entries)).toHaveCount(5);
        await expect(AnyDetail).toHaveCount(0);
        const Available = await Main.evaluate(Element => {
            const Style = getComputedStyle(Element);
            return Element.clientWidth - parseFloat(Style.paddingLeft) - parseFloat(Style.paddingRight);
        });
        const UnselectedBounds = await Bounds(Directory);
        expect(Math.abs(UnselectedBounds.width - Available)).toBeLessThanOrEqual(2);

        await Select.click();
        const Detail = page.getByRole('region', { name: 'Session session-1001 详情', exact: true });
        await expect(Detail.getByRole('heading', { level: 2, name: 'session-1001', exact: true })).toBeVisible();
        const Parameters = new URL(page.url()).searchParams;
        expect(Parameters.get('session')).toBe('session-1001');
        expect(Parameters.get('process')).toBe('PRISM-DEMO-01');
        expect(Parameters.get('identity_worker')).toBe('worker-01');
        expect(Parameters.get('identity_account')).toBe('acct-northstar');
        expect(Parameters.get('generation')).toBe('42');
        const Back = page.getByRole('button', { name: '返回连接列表', exact: true });
        if (Width < 768) {
            await expect(Directory).toBeHidden();
            await expect(Back).toBeFocused();
            await Back.click();
            await expect(Directory).toBeVisible();
            await expect(Detail).toBeHidden();
            await expect(Directory).toBeFocused();
        } else {
            await expect(Back).toBeHidden();
            await ExpectDirectoryPlacement(Directory, Detail, Width >= 1280, false);
            if (Width >= 1280) expect((await Bounds(Directory)).width).toBeLessThan(UnselectedBounds.width - 300);
        }

        await Select.click();
        await expect(AnyDetail).toHaveCount(0);
        expect(new URL(page.url()).searchParams.has('session')).toBe(false);
        expect(Math.abs((await Bounds(Directory)).width - UnselectedBounds.width)).toBeLessThanOrEqual(2);
        await ExpectNoPageOverflow(page);
    });
}

async function Bounds(Element: Locator): Promise<{ x: number; y: number; width: number; height: number }> {
    await expect(Element).toBeVisible();
    const Value = await Element.boundingBox();
    expect(Value).not.toBeNull();
    return Value!;
}

async function ExpectDirectoryPlacement(Directory: Locator, Detail: Locator, SideBySide: boolean, FixedDirectory: boolean): Promise<void> {
    await expect(Directory).toBeVisible();
    await expect(Detail).toBeVisible();
    const Left = await Bounds(Directory);
    const Right = await Bounds(Detail);
    if (SideBySide) {
        expect(Math.abs(Left.y - Right.y)).toBeLessThanOrEqual(1);
        expect(Left.x + Left.width).toBeLessThanOrEqual(Right.x + 1);
        expect(Right.width).toBeGreaterThanOrEqual(384);
        if (FixedDirectory) expect(Math.abs(Left.width - 288)).toBeLessThanOrEqual(1);
    } else {
        expect(Left.y + Left.height).toBeLessThanOrEqual(Right.y + 1);
        expect(Math.abs(Left.x - Right.x)).toBeLessThanOrEqual(1);
        expect(Math.abs(Left.width - Right.width)).toBeLessThanOrEqual(1);
    }
}

async function ExpectNoPageOverflow(PageValue: Page): Promise<void> {
    await PageValue.evaluate(() => document.fonts.ready);
    const Overflow = await PageValue.evaluate(() =>
        document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(Overflow).toBeLessThanOrEqual(1);
}
