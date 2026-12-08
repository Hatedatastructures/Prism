import { Component, lazy, Suspense } from 'react';
import type { ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { BrowserRouter, Route, Routes, useLocation } from 'react-router';
import { EmptyState } from '../Components/Ui';
import { Alert, AlertDescription, AlertTitle } from '../Components/ui/alert';
import { Button } from '../Components/ui/button';
import { DemoSource } from '../Services/DemoSource';
import { LiveSource } from '../Services/LiveSource';
import type { AdminServices } from './AdminSvc';
import { AppShell } from './AppShell';
import '../Styles/Theme.css';

const HomePage = lazy(() => import('../Features/Overview/HomePage'));
const IngressUi = lazy(() => import('../Features/Ingresses/IngressUi'));
const WorkerPage = lazy(() => import('../Features/Workers/WorkerPage'));
const AcctPage = lazy(() => import('../Features/Accounts/AcctPage'));
const GroupsPage = lazy(() => import('../Features/UserGroups/GroupsPage'));
const SessPage = lazy(() => import('../Features/Sessions/SessPage'));
const EventsPage = lazy(() => import('../Features/Events/EventsPage'));
const ConfigPage = lazy(() => import('../Features/Configuration/ConfigPage'));
const OpsPage = lazy(() => import('../Features/Operations/OpsPage'));
const ProtoPage = lazy(() => import('../Features/Protocols/ProtoPage'));
const ResPage = lazy(() => import('../Features/Resources/ResPage'));

const QueryClientValue = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false, staleTime: 2_000 } },
});
const RequestedSource = new URLSearchParams(window.location.search).get('source');
const Demo =
    RequestedSource === 'demo' ||
    (RequestedSource !== 'live' && import.meta.env.VITE_OPERATIONS_MODE === 'demo');
const Services: AdminServices = {
    Data: Demo ? new DemoSource() : new LiveSource(),
    Mode: Demo ? 'demo' : 'live',
};

/**
 * @brief 装配管理数据源、路由和页面外壳。
 * @return 管理应用的根组件。
 */
export function App(): ReactNode {
    return (
        <QueryClientProvider client={QueryClientValue}>
            <BrowserRouter>
                <Routes>
                    <Route element={<AppShell Services={Services} />}>
                        <Route
                            index
                            element={
                                <LazyPage>
                                    <HomePage />
                                </LazyPage>
                            }
                        />
                        <Route
                            path="ingresses"
                            element={
                                <LazyPage>
                                    <IngressUi />
                                </LazyPage>
                            }
                        />
                        <Route
                            path="workers"
                            element={
                                <LazyPage>
                                    <WorkerPage />
                                </LazyPage>
                            }
                        />
                        <Route
                            path="accounts"
                            element={
                                <LazyPage>
                                    <AcctPage />
                                </LazyPage>
                            }
                        />
                        <Route
                            path="user-groups"
                            element={
                                <LazyPage>
                                    <GroupsPage />
                                </LazyPage>
                            }
                        />
                        <Route
                            path="sessions"
                            element={
                                <LazyPage>
                                    <SessPage />
                                </LazyPage>
                            }
                        />
                        <Route
                            path="events"
                            element={
                                <LazyPage>
                                    <EventsPage />
                                </LazyPage>
                            }
                        />
                        <Route
                            path="configuration"
                            element={
                                <LazyPage>
                                    <ConfigPage />
                                </LazyPage>
                            }
                        />
                        <Route
                            path="operations"
                            element={
                                <LazyPage>
                                    <OpsPage />
                                </LazyPage>
                            }
                        />
                        <Route
                            path="protocols"
                            element={
                                <LazyPage>
                                    <ProtoPage />
                                </LazyPage>
                            }
                        />
                        <Route
                            path="resources"
                            element={
                                <LazyPage>
                                    <ResPage />
                                </LazyPage>
                            }
                        />
                        <Route
                            path="*"
                            element={
                                <EmptyState Title="页面不存在" Detail="请从左侧导航中选择一个管理页面。" />
                            }
                        />
                    </Route>
                </Routes>
            </BrowserRouter>
        </QueryClientProvider>
    );
}

/**
 * @brief 为延迟加载的页面提供加载状态和错误边界。
 * @param Input 待展示的页面内容。
 * @return 按当前路径隔离错误状态的页面容器。
 */
function LazyPage(Input: Readonly<{ children: ReactNode }>): ReactNode {
    const Location = useLocation();
    return (
        <PageErrorBoundary key={Location.pathname}>
            <Suspense
                fallback={
                    <div
                        className="flex min-h-48 items-center justify-center text-sm text-muted-foreground"
                        role="status">
                        正在打开页面…
                    </div>
                }>
                {Input.children}
            </Suspense>
        </PageErrorBoundary>
    );
}

/** @brief 保存页面错误边界的失败状态和诊断信息。 */
type PageErrorState = Readonly<{ Failed: boolean; Message: string }>;

/** @brief 捕获子页面渲染错误并展示可重试的回退界面。 */
class PageErrorBoundary extends Component<Readonly<{ children: ReactNode }>, PageErrorState> {
    /**
     * @brief 创建页面错误边界并初始化状态。
     * @param Props 待展示的子页面。
     */
    public constructor(Props: Readonly<{ children: ReactNode }>) {
        super(Props);
        this.state = { Failed: false, Message: '' };
    }

    /**
     * @brief 将子页面错误转换为边界状态。
     * @param Failure 页面抛出的错误。
     * @return 失败状态和可用于开发诊断的说明。
     */
    public static getDerivedStateFromError(Failure: unknown): PageErrorState {
        return { Failed: true, Message: Failure instanceof Error ? Failure.message : '页面渲染失败' };
    }

    /**
     * @brief 渲染子页面或失败回退界面。
     * @return 页面内容；失败时返回提示和重新加载入口。
     */
    public override render(): ReactNode {
        if (this.state.Failed)
            return (
                <Alert variant="destructive">
                    <AlertTitle>页面显示异常</AlertTitle>
                    <AlertDescription className="space-y-3">
                        数据解析或页面渲染失败，可以切换页面后重试。
                        {import.meta.env.DEV && (
                            <details>
                                <summary>开发诊断</summary>
                                <code className="mt-2 block whitespace-pre-wrap break-all rounded-md bg-background/60 p-2 text-xs">
                                    {this.state.Message}
                                </code>
                            </details>
                        )}
                        <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            onClick={() => window.location.reload()}>
                            重新加载
                        </Button>
                    </AlertDescription>
                </Alert>
            );
        return this.props.children;
    }
}
