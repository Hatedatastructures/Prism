/** @file Prism 运维路由的全局框架与主题。 */
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Outlet, useLocation, useNavigate } from 'react-router';
import { TooltipProvider } from '@/Components/ui/tooltip';
import { AppHeader, PrismMain } from '@/Components/Layout/AppHeader';
import { ConfigurationDraftUnloadGuard } from './CfgDraft';
import type { AdminServices } from './AdminSvc';
import { Navigation } from './Navigation';
import { useMonitor } from '../Features/Overview/UseMonitor';

/** @brief 界面支持的明暗主题。 */
type Theme = 'light' | 'dark';
const ThemeKey = 'prism-shadcn-admin-theme';

const Pages = new Map(
    Navigation.flatMap(Group =>
        Group.Items.map(Item => [Item.Path, Item.Label] as const),
    ),
);
Pages.set('/sessions', '连接');

/**
 * @brief 读取本机主题。
 * @return 保存值为 dark 时返回深色，其余情况返回浅色。
 */
function ReadTheme(): Theme {
    try {
        return window.localStorage.getItem(ThemeKey) === 'dark' ? 'dark' : 'light';
    } catch {
        return 'light';
    }
}

/**
 * @brief 承载运维导航、全局搜索和当前页面。
 * @param Input 提供数据源和运行模式的服务集合。
 * @return 管理页面的应用框架。
 */
export function AppShell(Input: Readonly<{ Services: AdminServices }>): ReactNode {
    const Location = useLocation();
    const Navigate = useNavigate();
    const [Theme, SetTheme] = useState<Theme>(ReadTheme);
    const Search = useMemo(() => new URLSearchParams(Location.search), [Location.search]);
    const Page = Pages.get(Location.pathname.replace(/\/+$/, '').toLowerCase() || '/');
    const Home = Location.pathname === '/';
    const Monitor = useMonitor(Input.Services, false);
    const Overview = useQuery({
        queryKey: ['operations', 'overview'],
        enabled: !Home,
        queryFn: () => Input.Services.Data.GetOverview(),
        retry: false,
        staleTime: 1_000,
        refetchInterval: 5_000,
        refetchOnWindowFocus: true,
        refetchIntervalInBackground: false,
    });
    const Snapshot = Home ? Monitor.data?.Resource.Data : Overview.data;
    const QueryClient = useQueryClient();
    const Generation = Snapshot?.Process.GenerationId;
    const LastGeneration = useRef(Generation);
    useEffect(() => {
        if (!Generation || Input.Services.Mode !== 'live') return;
        if (LastGeneration.current && LastGeneration.current !== Generation) {
            // 同一进程热发布后，端口名和协议 ID 可以复用，历史窗口已重新开始。
            void QueryClient.resetQueries({ queryKey: ['operations', 'comparison'] });
        }
        LastGeneration.current = Generation;
    }, [Generation, Input.Services.Mode, QueryClient]);
    const Health = (Home ? Monitor.isError : Overview.isError)
        ? 'sampling-failed' : (Snapshot?.Health.Status ?? 'waiting');
    useLayoutEffect(() => {
        const Root = document.documentElement;
        Root.classList.toggle('dark', Theme === 'dark');
        Root.dataset.theme = Theme;
        Root.style.colorScheme = Theme;
        const ThemeColor = document.querySelector<HTMLMetaElement>('meta[name="theme-color"]');
        const CanvasColor = getComputedStyle(Root).getPropertyValue('--canvas').trim();
        if (ThemeColor && CanvasColor) {
            ThemeColor.content = CanvasColor;
        }
    }, [Theme]);
    useEffect(() => {
        document.title = `${Page ?? 'Prism'} · Prism Control Plane`;
    }, [Page]);
    useEffect(() => {
        try {
            window.localStorage.setItem(ThemeKey, Theme);
        } catch {
            // 无法持久化时，仅保持当前会话主题。
        }
    }, [Theme]);
    useEffect(() => {
        if (Input.Services.Mode !== 'demo') {
            return;
        }

        const Next = new URLSearchParams(Location.search);
        if (Next.get('source') !== 'demo') {
            Next.set('source', 'demo');
            Navigate({ pathname: Location.pathname, search: Next.toString() }, { replace: true });
        }
    }, [Input.Services.Mode, Location.pathname, Location.search, Navigate]);
    return (
        <TooltipProvider delayDuration={150}>
            <div className="prism-shell prism-frame">
                <ConfigurationDraftUnloadGuard />
                <a
                    className="sr-only rounded-md bg-primary px-3 py-2 text-primary-foreground focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50"
                    href="#main-content">
                    跳到主内容
                </a>
                <AppHeader
                    Services={Input.Services}
                    Search={Search}
                    Health={Health}
                    ProcessId={Snapshot?.Process.Id}
                    Dark={Theme === 'dark'}
                    OnThemeToggle={() => SetTheme(Value => (Value === 'dark' ? 'light' : 'dark'))}
                />
                <PrismMain>
                    {Input.Services.Mode === 'live' && Overview.isError && Location.pathname !== '/' && (
                        <div className="mb-4 rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive">
                            真实管理接口不可用。
                            <a className="ml-2 font-medium underline underline-offset-4" href="/?source=demo">
                                打开演示预览
                            </a>
                        </div>
                    )}
                    <Outlet context={Input.Services} />
                </PrismMain>
            </div>
        </TooltipProvider>
    );
}
