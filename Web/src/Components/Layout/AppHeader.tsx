/** @file Prism 的左侧导航、手机顶栏、搜索和实例工具。 */
import { useState, type ReactNode } from 'react';
import { ChevronDown, Database, Moon, PanelLeftClose, PanelLeftOpen, Sun } from 'lucide-react';
import { Link } from 'react-router';
import { Button } from '@/Components/ui/button';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/Components/ui/tooltip';
import {
    DropMenu,
    DropdownMenuContent,
    DropdownMenuItem,
    DropdownMenuLabel,
    DropdownMenuSeparator,
    DropdownMenuTrigger,
} from '@/Components/ui/DropMenu';
import { WithTime } from '../../Features/TimeRange';
import type { HealthState } from '../../Services/DataSource';
import { ResSearch } from '../../App/ResSearch';
import type { AdminServices } from '../../App/AdminSvc';
import { AppNavigation, MobileNavigation } from './AppSidebar';

/** @brief 实例菜单展示的健康状态，包含等待和采样失败。 */
type InstanceHealth = HealthState | 'waiting' | 'sampling-failed';
const HealthLabels: Readonly<Record<InstanceHealth, string>> = {
    healthy: '健康',
    degraded: '已降级',
    unhealthy: '异常',
    draining: '排空中',
    unknown: '状态未知',
    waiting: '等待采样',
    'sampling-failed': '采样失败',
};

const NavPreference = 'prism-show-navigation-labels';

function ReadNavigationLabels(): boolean {
    try {
        return window.localStorage.getItem(NavPreference) === 'true';
    } catch {
        return false;
    }
}

export function AppHeader(
    Input: Readonly<{
        Services: AdminServices;
        Search: URLSearchParams;
        Health: InstanceHealth;
        ProcessId?: string | undefined;
        Dark: boolean;
        OnThemeToggle: () => void;
    }>,
): ReactNode {
    const ThemeLabel = Input.Dark ? '切换浅色主题' : '切换深色主题';
    const [ShowLabels, SetShowLabels] = useState(ReadNavigationLabels);
    const NavLabel = ShowLabels ? '收起侧栏' : '展开侧栏';
    function ToggleLabels(): void {
        SetShowLabels(!ShowLabels);
        try {
            window.localStorage.setItem(NavPreference, String(!ShowLabels));
        } catch {
            // 不允许保存偏好时，只在当前页面切换。
        }
    }
    return (
        <header className="prism-chrome" data-compact={!ShowLabels}>
            <div className="prism-chrome-inner">
                <MobileNavigation Search={Input.Search} />
                <Link to={WithTime('/', Input.Search)} aria-label="Prism 首页" className="prism-brand">
                    <img src="/PrismMark.svg" alt="" width={26} height={26} />
                    <strong>Prism</strong>
                </Link>
                <div className="prism-search-area">
                    <ResSearch Services={Input.Services} />
                </div>
                <AppNavigation Search={Input.Search} Compact={!ShowLabels} />
                <div className="prism-global-actions">
                    <SourceMenu Mode={Input.Services.Mode} Health={Input.Health} ProcessId={Input.ProcessId} />
                    <div className="prism-view-actions">
                        <Tooltip>
                            <TooltipTrigger asChild>
                                <Button variant="ghost" size="icon" className="prism-chrome-control"
                                    type="button" onClick={Input.OnThemeToggle} aria-label={ThemeLabel}>
                                    {Input.Dark ? <Sun aria-hidden="true" /> : <Moon aria-hidden="true" />}
                                </Button>
                            </TooltipTrigger>
                            <TooltipContent>{ThemeLabel}</TooltipContent>
                        </Tooltip>
                        <Tooltip>
                            <TooltipTrigger asChild>
                                <Button variant="ghost" size="icon" type="button" onClick={ToggleLabels}
                                    aria-label={NavLabel} aria-expanded={ShowLabels}
                                    aria-controls="prism-desktop-nav" className="prism-chrome-control prism-rail-toggle">
                                    {ShowLabels ? <PanelLeftClose aria-hidden="true" /> : <PanelLeftOpen aria-hidden="true" />}
                                </Button>
                            </TooltipTrigger>
                            <TooltipContent side="right">{NavLabel}</TooltipContent>
                        </Tooltip>
                    </div>
                </div>
            </div>
        </header>
    );
}

function SourceMenu(Input: Readonly<{
    Mode: 'demo' | 'live';
    Health: InstanceHealth;
    ProcessId?: string | undefined;
}>): ReactNode {
    const IsDemo = Input.Mode === 'demo';
    return (
        <DropMenu>
            <DropdownMenuTrigger asChild>
                <Button variant="ghost" type="button" data-mode={Input.Mode} data-health={Input.Health}
                    className="prism-chrome-control prism-source"
                    aria-label={`数据源：${IsDemo ? '演示模式' : '真实实例'}`}>
                    <span className="prism-source-dot" aria-hidden="true" />
                    <span>{IsDemo ? '演示' : '真实'}<span className="prism-source-suffix">{IsDemo ? '模式' : '实例'}</span></span>
                    <ChevronDown aria-hidden="true" />
                </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-60">
                <DropdownMenuLabel>{IsDemo ? '演示模式' : `真实实例 · ${HealthLabels[Input.Health]}`}</DropdownMenuLabel>
                {Input.ProcessId && <p className="mx-2 mb-1 break-all font-mono text-xs">{Input.ProcessId}</p>}
                <p className="px-2 pb-2 text-xs leading-5 text-muted-foreground">
                    {IsDemo
                        ? '当前展示示例数据，操作不会影响真实实例。'
                        : '当前连接真实管理接口，操作将作用于该实例。'}
                </p>
                <DropdownMenuSeparator />
                <DropdownMenuItem asChild>
                    <a href={IsDemo ? '/?source=live' : '/?source=demo'}>
                        <Database aria-hidden="true" />
                        {IsDemo ? '切换真实实例' : '打开演示预览'}
                    </a>
                </DropdownMenuItem>
            </DropdownMenuContent>
        </DropMenu>
    );
}

export function PrismMain(Input: Readonly<{ children: ReactNode }>): ReactNode {
    return (
        <main id="main-content" tabIndex={-1} className="prism-content-width prism-main @container/content">
            {Input.children}
        </main>
    );
}
