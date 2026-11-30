/** @file 基于 shadcn-admin AppSidebar 结构的 Prism 主导航。 */
import type { ReactNode } from 'react';
import { CircleDot, Ellipsis, Server, Settings2, X } from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { Link, NavLink, useMatch } from 'react-router';
import { Avatar, AvatarFallback, AvatarBadge } from '@/Components/ui/avatar';
import { Button } from '@/Components/ui/button';
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger } from '@/Components/ui/dropdown-menu';
import { Sidebar, SidebarContent, SidebarFooter, SidebarGroup, SidebarGroupContent, SidebarGroupLabel, SidebarHeader, SidebarMenu, SidebarMenuButton, SidebarMenuItem, SidebarRail, useSidebar } from '@/Components/ui/sidebar';
import { WithTime } from '../../Features/TimeRange';
import type { HealthState } from '../../Services/AdminDataSource';

export type PrismNavItem = Readonly<{ Path: string; Label: string; Icon: LucideIcon }>;
export type PrismNavGroup = Readonly<{ Label: string; Items: readonly PrismNavItem[] }>;
type InstanceHealth = HealthState | 'waiting' | 'sampling-failed';
type SidebarInstance = Readonly<{ Mode: 'demo' | 'live'; Health: InstanceHealth; Search: URLSearchParams; ProcessId?: string | undefined }>;

const HealthLabels: Readonly<Record<InstanceHealth, string>> = {
    healthy: '健康', degraded: '已降级', unhealthy: '异常', draining: '排空中', unknown: '状态未知',
    waiting: '等待采样', 'sampling-failed': '采样失败',
};

function NavItem(Input: Readonly<{ Item: PrismNavItem; Search: URLSearchParams }>): ReactNode {
    const SidebarState = useSidebar();
    const Active = useMatch(Input.Item.Path) !== null;
    return <SidebarMenuItem><SidebarMenuButton asChild isActive={Active} tooltip={Input.Item.Label}
        className="prism-nav-link relative h-9 gap-2.5 px-3 font-medium [&_svg]:text-muted-foreground data-active:[&_svg]:text-sidebar-accent-foreground">
        <NavLink to={WithTime(Input.Item.Path, Input.Search)} end onClick={() => SidebarState.setOpenMobile(false)}>
            <Input.Item.Icon strokeWidth={1.75} aria-hidden="true" /><span>{Input.Item.Label}</span>
        </NavLink>
    </SidebarMenuButton></SidebarMenuItem>;
}

function PrismBrand(Input: Readonly<{ Search: URLSearchParams }>): ReactNode {
    const SidebarState = useSidebar();
    return <>
        <Link to={WithTime('/', Input.Search)} onClick={() => SidebarState.setOpenMobile(false)} aria-label="Prism 首页"
            className="flex min-w-0 items-center gap-2.5 rounded-md focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring">
            <img src="/PrismMark.svg" alt="" width={32} height={32} className="size-8 shrink-0" />
            <strong className="min-w-0 truncate text-xl font-semibold tracking-tight group-data-[collapsible=icon]:hidden">Prism</strong>
        </Link>
        {SidebarState.isMobile && <Button type="button" variant="ghost" size="icon" aria-label="关闭导航" onClick={() => SidebarState.setOpenMobile(false)}><X aria-hidden="true" /></Button>}
    </>;
}

function PrismNavGroup(Input: Readonly<{ Group: PrismNavGroup; Search: URLSearchParams }>): ReactNode {
    return <SidebarGroup className="px-3 py-2.5" role="group" aria-label={Input.Group.Label}><SidebarGroupLabel className="h-7 px-3 text-[11px] font-semibold tracking-wide group-data-[collapsible=icon]:hidden">{Input.Group.Label}</SidebarGroupLabel><SidebarGroupContent><SidebarMenu className="gap-0.5">
        {Input.Group.Items.map(Item => <NavItem Item={Item} Search={Input.Search} key={Item.Path} />)}
    </SidebarMenu></SidebarGroupContent></SidebarGroup>;
}

function PrismNavUser(Input: SidebarInstance): ReactNode {
    const SidebarState = useSidebar();
    const StatusTone = Input.Mode === 'demo' ? 'bg-muted text-muted-foreground' : Input.Health === 'healthy'
        ? 'bg-[var(--success-surface)] text-[var(--success)]' : ['unhealthy', 'sampling-failed'].includes(Input.Health)
            ? 'bg-[var(--danger-surface)] text-[var(--danger-text)]' : 'bg-[var(--warning-surface)] text-[var(--warning)]';
    return <SidebarMenu><SidebarMenuItem><DropdownMenu><DropdownMenuTrigger asChild><SidebarMenuButton size="lg" tooltip="实例状态" className="prism-instance h-14 gap-3" aria-label="查看实例状态与设置">
        <Avatar size="default" className="group-data-[collapsible=icon]:size-4"><AvatarFallback className="bg-muted text-muted-foreground"><Server aria-hidden="true" /></AvatarFallback><AvatarBadge className={StatusTone}><CircleDot aria-hidden="true" /></AvatarBadge></Avatar>
        <div className="grid min-w-0 flex-1 gap-0.5 text-left text-sm leading-tight group-data-[collapsible=icon]:hidden"><span className="truncate font-medium">{Input.Mode === 'demo' ? '演示实例' : 'Prism 实例'}</span><span className="truncate font-mono text-xs text-muted-foreground">{Input.ProcessId ?? HealthLabels[Input.Health]}</span></div><Ellipsis className="ml-auto size-4 text-muted-foreground group-data-[collapsible=icon]:hidden" aria-hidden="true" />
    </SidebarMenuButton></DropdownMenuTrigger><DropdownMenuContent className="w-60" align="end" side={SidebarState.isMobile ? 'top' : 'right'} sideOffset={8}><DropdownMenuLabel>运行状态</DropdownMenuLabel><DropdownMenuItem disabled><CircleDot className={StatusTone} aria-hidden="true" />{Input.Mode === 'demo' ? '演示模式' : HealthLabels[Input.Health]}</DropdownMenuItem><DropdownMenuSeparator /><DropdownMenuItem asChild><NavLink to={WithTime('/configuration', Input.Search)} onClick={() => SidebarState.setOpenMobile(false)}><Settings2 aria-hidden="true" />实例配置</NavLink></DropdownMenuItem></DropdownMenuContent></DropdownMenu></SidebarMenuItem></SidebarMenu>;
}

export function PrismAppSidebar(Input: SidebarInstance & Readonly<{ Groups: readonly PrismNavGroup[] }>): ReactNode {
    return <Sidebar variant="inset" collapsible="icon">
        <SidebarHeader className="h-14 shrink-0 flex-row items-center justify-between px-4 py-0 group-data-[collapsible=icon]:justify-center group-data-[collapsible=icon]:px-0"><PrismBrand Search={Input.Search} /></SidebarHeader>
        <SidebarContent><nav aria-label="主导航">{Input.Groups.map(Group => <PrismNavGroup Group={Group} Search={Input.Search} key={Group.Label} />)}</nav></SidebarContent>
        <SidebarFooter className="px-3 py-2"><PrismNavUser Mode={Input.Mode} Health={Input.Health} Search={Input.Search} ProcessId={Input.ProcessId} /></SidebarFooter>
        <SidebarRail />
    </Sidebar>;
}
