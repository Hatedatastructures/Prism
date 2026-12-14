import { expect, test, type Locator, type Page } from '@playwright/test';
import { RecordRows, Records } from './Present';

const Widths = [767, 768, 1023, 1024, 1279, 1280] as const;
const Pages = [
    ['/', '运行概览'],
    ['/workers', '工作线程'],
    ['/accounts', '代理账户'],
    ['/user-groups', '用户组'],
    ['/sessions', '连接'],
    ['/events', '事件流'],
    ['/ingresses', '端口'],
    ['/protocols', '协议'],
    ['/resources', '资源分析'],
    ['/configuration', '配置'],
    ['/operations', '操作中心'],
] as const;
const NavigationPaths = Pages.map(([Path]) => Path).filter(Path => Path !== '/sessions');
const Directories = [
    {
        Path: '/accounts',
        Name: '账户',
        List: '账户列表',
        Select: /^blue-hour acct-blue-hour$/,
        Title: 'blue-hour',
        Parameter: 'account',
        Identity: 'acct-blue-hour',
        Back: '返回账户目录',
    },
    {
        Path: '/user-groups',
        Name: '用户组',
        List: '用户组列表',
        Select: /标准用户/,
        Title: '标准用户',
        Parameter: 'group',
        Identity: 'group-standard',
        Back: '返回分组目录',
    },
    {
        Path: '/operations',
        Name: '操作',
        List: '操作列表',
        Select: /^排空 Worker op-6399$/,
        Title: '排空 Worker',
        Parameter: 'operation',
        Identity: 'op-6399',
        Back: '返回操作目录',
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

    test(`${Width}px：左侧导航在 1024px 边界切换为抽屉并恢复焦点`, async ({ page }) => {
        await page.setViewportSize({ width: Width, height: 1000 });
        await page.goto('/accounts?source=demo');
        const Trigger = page.getByRole('button', { name: '展开或收起导航', exact: true });
        const Navigation = page.getByRole('navigation', { name: '主导航', exact: true });
        const Drawer = page.getByRole('dialog', { name: '主导航', exact: true });
        const CheckNavigation = async (): Promise<void> => {
            await expect(Navigation.getByRole('link')).toHaveCount(NavigationPaths.length);
            await expect(Navigation.getByRole('link', { name: '端口', exact: true })).toBeVisible();
            await expect(Navigation.locator('a[href^="/sessions"]')).toHaveCount(0);
            await expect(Navigation.getByRole('link', { name: '连接', exact: true })).toHaveCount(0);
        };
        if (Width < 1024) {
            await expect(Trigger).toBeVisible();
            await expect(Navigation).toHaveCount(0);
            await expect(Trigger).toHaveAttribute('aria-expanded', 'false');
            await Trigger.click();
            await expect(Drawer).toBeVisible();
            await CheckNavigation();
            await expect(Drawer).toHaveAttribute('aria-modal', 'true');
            await expect(Navigation.getByRole('link', { name: '运行概览', exact: true })).toBeVisible();
            // 抽屉为模态，触发按钮在打开期间被移出可访问性树。
            await expect(page.locator('.prism-mobile-nav button[aria-controls]')).toHaveAttribute('aria-expanded', 'true');
            const DrawerBounds = await Bounds(Drawer);
            expect(DrawerBounds.width).toBeGreaterThanOrEqual(240);
            expect(DrawerBounds.x).toBeCloseTo(0, 0);
            expect(DrawerBounds.x + DrawerBounds.width).toBeLessThan(Width);
            await page.keyboard.press('Escape');
            await expect(Drawer).toBeHidden();
            await expect(Trigger).toBeFocused();
            await expect(Trigger).toHaveAttribute('aria-expanded', 'false');
        } else {
            await expect(Trigger).toBeHidden();
            await expect(Navigation).toBeVisible();
            await expect(Drawer).toHaveCount(0);
            await expect(Navigation.getByRole('link', { name: '账户', exact: true }))
                .toHaveAttribute('aria-current', 'page');
            const NavigationBounds = await Bounds(Navigation);
            const MainBounds = await Bounds(page.getByRole('main'));
            expect(NavigationBounds.x + NavigationBounds.width).toBeLessThanOrEqual(MainBounds.x);
            expect(NavigationBounds.height).toBeGreaterThan(NavigationBounds.width);
            await CheckNavigation();
            const Configuration = Navigation.getByRole('link', { name: '配置', exact: true });
            await Configuration.press('Enter');
            await expect(Configuration).toHaveAttribute('aria-current', 'page');
            await expect(Configuration).toBeFocused();
            await expect(page.getByRole('heading', { name: '配置', exact: true })).toBeVisible();
        }
        await ExpectNoPageOverflow(page);
    });

    for (const DirectoryCase of Directories) {
        test(`${Width}px：${DirectoryCase.Name}目录按 768px 切换、1280px 使用 288px 目录分栏`, async ({
            page,
        }) => {
            await page.setViewportSize({ width: Width, height: 1000 });
            await page.goto(`${DirectoryCase.Path}?source=demo`);
            const Directory = page.getByRole('region', { name: `${DirectoryCase.Name}目录`, exact: true });
            const Detail = page.getByRole('region', { name: `${DirectoryCase.Name}详情`, exact: true });
            const Entries = page.getByRole('list', {
                name: DirectoryCase.List,
                exact: true,
                includeHidden: true,
            });
            const Select = Entries.getByRole('button', { name: DirectoryCase.Select, includeHidden: true });
            const Back = page.getByRole('button', { name: DirectoryCase.Back, exact: true });
            await expect(Directory).toBeVisible();
            await expect(RecordRows(Entries)).not.toHaveCount(0);
            if (Width < 768) await expect(Detail).toBeHidden();
            else await expect(Detail).toBeVisible();

            await Select.click();
            await expect(
                Detail.getByRole('heading', { level: 2, name: DirectoryCase.Title, exact: true }),
            ).toBeVisible();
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
                expect(new URL(page.url()).searchParams.get(DirectoryCase.Parameter)).toBe(
                    DirectoryCase.Identity,
                );
            } else {
                await expect(Directory).toBeVisible();
                await expect(Back).toBeHidden();
                await ExpectDirectoryPlacement(Directory, Detail, Width >= 1280, true);
            }
            await ExpectNoPageOverflow(page);
        });
    }

    test(`${Width}px：连接列表和详情独立使用全宽，返回恢复列表焦点`, async ({ page }) => {
        await page.setViewportSize({ width: Width, height: 1000 });
        await page.goto('/sessions?source=demo&view=analysis');
        const Main = page.getByRole('main');
        const Directory = page.getByRole('region', { name: 'Session 连接列表', exact: true });
        const Snapshot = page.getByRole('complementary', { name: '连接快照分析', exact: true });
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
        const Workspace = page.getByRole('tabpanel').filter({ has: Directory });
        const WorkspaceBounds = await Bounds(Workspace);
        const UnselectedBounds = await Bounds(Directory);
        expect(Math.abs(WorkspaceBounds.width - Available)).toBeLessThanOrEqual(2);
        const SnapshotBounds = await Bounds(Snapshot);
        const Toolbar = await Bounds(page.getByRole('group', { name: '连接筛选', exact: true }));
        expect(Toolbar.y + Toolbar.height).toBeLessThan(SnapshotBounds.y);
        expect(SnapshotBounds.y + SnapshotBounds.height).toBeLessThan(UnselectedBounds.y);
        expect(Math.abs(SnapshotBounds.width - Available)).toBeLessThanOrEqual(2);
        expect(Math.abs(UnselectedBounds.width - Available)).toBeLessThanOrEqual(2);

        await Select.click();
        const Detail = page.getByRole('region', { name: 'Session session-1001 详情', exact: true });
        await expect(
            Detail.getByRole('heading', { level: 2, name: 'session-1001', exact: true }),
        ).toBeVisible();
        const Parameters = new URL(page.url()).searchParams;
        expect(Parameters.get('session')).toBe('session-1001');
        expect(Parameters.get('process')).toBe('PRISM-DEMO-01');
        expect(Parameters.get('identity_worker')).toBe('worker-01');
        expect(Parameters.get('identity_account')).toBe('acct-northstar');
        expect(Parameters.get('generation')).toBe('42');
        const Back = page.getByRole('button', { name: '返回连接列表', exact: true });
        await expect(Directory).toBeHidden();
        expect(Math.abs((await Bounds(Detail)).width - Available)).toBeLessThanOrEqual(2);
        await expect(Back).toBeFocused();
        await Back.click();
        await expect(Directory).toBeVisible();
        await expect(AnyDetail).toHaveCount(0);
        await expect(Directory).toBeFocused();
        expect(new URL(page.url()).searchParams.has('session')).toBe(false);
        expect(Math.abs((await Bounds(Directory)).width - UnselectedBounds.width)).toBeLessThanOrEqual(2);
        await ExpectNoPageOverflow(page);
    });
}

test('图标栏支持键盘提示，文字偏好跨刷新和手机抽屉保留', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 720 });
    await page.goto('/?source=demo');
    const Nav = page.getByRole('navigation', { name: '主导航', exact: true });
    const Operations = Nav.getByRole('link', { name: '操作中心', exact: true });
    const Expand = page.getByRole('button', { name: '展开侧栏', exact: true });
    const Collapse = page.getByRole('button', { name: '收起侧栏', exact: true });
    const ExpectAllLinks = async (): Promise<void> => {
        await page.evaluate(() => document.fonts.ready);
        await expect(Nav.getByRole('link')).toHaveCount(NavigationPaths.length);
        const Paths = await Nav.getByRole('link').evaluateAll(Links => Links.map(Link => new URL((Link as HTMLAnchorElement).href).pathname));
        expect(Paths.sort()).toEqual([...NavigationPaths].sort());
        await expect(Nav.getByRole('link').first()).toBeInViewport({ ratio: 1 });
        await expect(Operations).toBeInViewport({ ratio: 1 });
        await expect.poll(() => Nav.evaluate(Element => Element.scrollHeight - Element.clientHeight))
            .toBeLessThanOrEqual(1);
    };

    await expect(Expand).toHaveAttribute('aria-expanded', 'false');
    await ExpectAllLinks();
    await Operations.focus();
    await expect(page.getByRole('tooltip', { name: '操作中心', exact: true })).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(Operations).toBeFocused();
    await Expand.press('Enter');
    await expect(Collapse).toBeFocused();
    await expect(Collapse).toHaveAttribute('aria-expanded', 'true');
    await ExpectAllLinks();

    await page.reload();
    await expect(Collapse).toBeVisible();
    await page.setViewportSize({ width: 390, height: 844 });
    await page.getByRole('button', { name: '展开或收起导航' }).click();
    await expect(Operations.getByText('操作中心', { exact: true })).toBeVisible();
    await page.keyboard.press('Escape');
    await page.setViewportSize({ width: 1024, height: 600 });
    await expect(Collapse).toBeVisible();
    await ExpectAllLinks();
    await Collapse.press('Space');
    await expect(Expand).toBeFocused();
    await ExpectAllLinks();
    await ExpectNoPageOverflow(page);
});

async function Bounds(Element: Locator): Promise<{ x: number; y: number; width: number; height: number }> {
    await expect(Element).toBeVisible();
    const Value = await Element.boundingBox();
    expect(Value).not.toBeNull();
    return Value!;
}

async function ExpectDirectoryPlacement(
    Directory: Locator,
    Detail: Locator,
    SideBySide: boolean,
    FixedDirectory: boolean,
): Promise<void> {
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
    const Overflow = await PageValue.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(Overflow).toBeLessThanOrEqual(1);
}
