/** @file 基于 shadcn-admin AppSidebar 结构的 Prism 主导航。 */
import type { ReactNode } from 'react';
import { ChevronDown, CircleDot, Ellipsis, MonitorCog, Settings2, X } from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { NavLink, useLocation } from 'react-router';
import { Avatar, AvatarFallback, AvatarBadge } from '@/Components/ui/avatar';
import { Button } from '@/Components/ui/button';
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger } from '@/Components/ui/dropdown-menu';
import { Sidebar, SidebarContent, SidebarFooter, SidebarGroup, SidebarGroupContent, SidebarGroupLabel, SidebarHeader, SidebarMenu, SidebarMenuButton, SidebarMenuItem, SidebarRail, useSidebar } from '@/Components/ui/sidebar';
import { WithTime } from '../../Features/TimeRange';

export type PrismNavItem = Readonly<{ Path: string; Label: string; Icon: LucideIcon; End?: boolean }>;
export type PrismNavGroup = Readonly<{ Label: string; Icon: LucideIcon; Items: readonly PrismNavItem[] }>;

function NavItem(Input: Readonly<{ Item: PrismNavItem; Search: URLSearchParams }>): ReactNode {
    const SidebarState = useSidebar();
    const Location = useLocation();
    const Active = Input.Item.End ? Location.pathname === Input.Item.Path : Input.Item.Path === '/' ? Location.pathname === '/' : Location.pathname.startsWith(Input.Item.Path);
    return <SidebarMenuItem><SidebarMenuButton asChild isActive={Active} tooltip={Input.Item.Label} className="relative h-10 gap-2.5 px-3 font-medium transition-colors motion-reduce:transition-none data-active:bg-sidebar-accent data-active:text-sidebar-accent-foreground data-active:shadow-[inset_3px_0_0_var(--accent)]">
        <NavLink to={WithTime(Input.Item.Path, Input.Search)} {...(Input.Item.End === undefined ? {} : { end: Input.Item.End })} onClick={() => SidebarState.setOpenMobile(false)}>
            {({ isActive }) => <><Input.Item.Icon aria-hidden="true" /><span data-active={isActive}>{Input.Item.Label}</span></>}
        </NavLink>
    </SidebarMenuButton></SidebarMenuItem>;
}

function PrismTeamSwitcher(): ReactNode {
    const SidebarState = useSidebar();
    return <div className="flex min-w-0 items-center gap-1"><SidebarMenu><SidebarMenuItem><DropdownMenu><DropdownMenuTrigger asChild><SidebarMenuButton size="lg" aria-label="Prism 工作空间" className="h-12 gap-3 data-open:bg-sidebar-accent data-open:text-sidebar-accent-foreground">
        <img src="/PrismMark.svg" alt="" className="size-8 shrink-0 rounded-lg" />
        <div className="grid min-w-0 flex-1 gap-1 text-left leading-tight"><span className="truncate text-base font-semibold tracking-tight">Prism</span><span className="truncate text-xs text-muted-foreground">代理运行管理</span></div><ChevronDown className="ml-auto size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
    </SidebarMenuButton></DropdownMenuTrigger><DropdownMenuContent className="w-60" align="start" side={SidebarState.isMobile ? 'bottom' : 'right'} sideOffset={8}>
        <DropdownMenuLabel>当前工作空间</DropdownMenuLabel><DropdownMenuItem disabled><img src="/PrismMark.svg" alt="" className="size-5 rounded-sm" />Prism 运行管理</DropdownMenuItem><DropdownMenuSeparator /><DropdownMenuItem disabled><MonitorCog aria-hidden="true" />运行实例由数据源确定</DropdownMenuItem>
    </DropdownMenuContent></DropdownMenu></SidebarMenuItem></SidebarMenu>{SidebarState.isMobile && <Button type="button" variant="ghost" size="icon" className="shrink-0" aria-label="关闭导航" onClick={() => SidebarState.setOpenMobile(false)}><X aria-hidden="true" /></Button>}</div>;
}

function PrismNavGroup(Input: Readonly<{ Group: PrismNavGroup; Search: URLSearchParams }>): ReactNode {
    return <SidebarGroup className="px-3 py-2" role="group" aria-label={Input.Group.Label}><SidebarGroupLabel className="h-7 px-3 text-[11px] font-medium tracking-wide group-data-[collapsible=icon]:hidden">{Input.Group.Label}</SidebarGroupLabel><SidebarGroupContent><SidebarMenu>
        {Input.Group.Items.map(Item => <NavItem Item={Item} Search={Input.Search} key={Item.Path} />)}
    </SidebarMenu></SidebarGroupContent></SidebarGroup>;
}

function PrismNavUser(Input: Readonly<{ Mode: 'demo' | 'live'; Health: string; Search: URLSearchParams; ProcessId?: string | undefined }>): ReactNode {
    const SidebarState = useSidebar();
    const StatusTone = Input.Mode === 'demo' ? 'bg-muted text-muted-foreground' : Input.Health === 'healthy'
        ? 'bg-[var(--success-surface)] text-[var(--success)]' : ['unhealthy', 'sampling-failed'].includes(Input.Health)
            ? 'bg-[var(--danger-surface)] text-[var(--danger-text)]' : 'bg-[var(--warning-surface)] text-[var(--warning)]';
    return <SidebarMenu><SidebarMenuItem><DropdownMenu><DropdownMenuTrigger asChild><SidebarMenuButton size="lg" tooltip="实例状态" className="h-14 gap-3" aria-label="查看实例状态与设置">
        <Avatar size="default"><AvatarFallback className="bg-muted font-medium text-muted-foreground">PR</AvatarFallback><AvatarBadge className={StatusTone}><CircleDot /></AvatarBadge></Avatar>
        <div className="grid flex-1 text-left text-sm leading-tight"><span className="truncate font-medium">{Input.Mode === 'demo' ? '演示工作空间' : 'Prism 实例'}</span><span className="truncate text-xs text-muted-foreground">{Input.Mode === 'demo' ? '示例数据，操作不出站' : Input.ProcessId ? `PID ${Input.ProcessId}` : '正在读取实例身份'}</span></div><Ellipsis className="ml-auto size-4" aria-hidden="true" />
    </SidebarMenuButton></DropdownMenuTrigger><DropdownMenuContent className="w-60" align="end" side={SidebarState.isMobile ? 'top' : 'right'} sideOffset={8}><DropdownMenuLabel>运行状态</DropdownMenuLabel><DropdownMenuItem disabled><CircleDot className={StatusTone} aria-hidden="true" />{Input.Mode === 'demo' ? '演示模式' : Input.Health || '等待采样'}</DropdownMenuItem><DropdownMenuSeparator /><DropdownMenuItem asChild><NavLink to={WithTime('/configuration', Input.Search)} onClick={() => SidebarState.setOpenMobile(false)}><Settings2 aria-hidden="true" />实例配置</NavLink></DropdownMenuItem></DropdownMenuContent></DropdownMenu></SidebarMenuItem></SidebarMenu>;
}

export function PrismAppSidebar(Input: Readonly<{ Groups: readonly PrismNavGroup[]; Search: URLSearchParams; Mode: 'demo' | 'live'; Health: string; ProcessId?: string | undefined }>): ReactNode {
    return <Sidebar variant="sidebar" collapsible="icon"><SidebarHeader className="h-14 shrink-0 justify-center border-b border-sidebar-border px-3 py-0"><PrismTeamSwitcher /></SidebarHeader><SidebarContent className="py-3"><nav aria-label="主导航">{Input.Groups.map(Group => <PrismNavGroup Group={Group} Search={Input.Search} key={Group.Label} />)}</nav></SidebarContent><SidebarFooter className="border-t border-sidebar-border px-3 py-2"><PrismNavUser Mode={Input.Mode} Health={Input.Health} Search={Input.Search} ProcessId={Input.ProcessId} /></SidebarFooter><SidebarRail /></Sidebar>;
}
