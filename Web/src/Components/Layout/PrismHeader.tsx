/** @file 基于 shadcn-admin Header / Main 组合的 Prism 页面框架。 */
import type { ReactNode } from 'react';
import { Bell, ChevronDown, ChevronRight, Database, Moon, Sun } from 'lucide-react';
import { Link } from 'react-router';
import { Button } from '@/Components/ui/button';
import { Separator } from '@/Components/ui/separator';
import { SidebarTrigger } from '@/Components/ui/sidebar';
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger } from '@/Components/ui/dropdown-menu';
import { ResourceSearch } from '../../App/ResourceSearch';
import type { AdminServices } from '../../App/AdminServices';

export function PrismHeader(Input: Readonly<{
    Services: AdminServices; Search: URLSearchParams; CurrentPage: string; Group: string | undefined;
    Dark: boolean; OnThemeToggle: () => void;
}>): ReactNode {
    return <header className="prism-topbar sticky top-0 z-40 h-14 shrink-0 border-b">
        <div className="mx-auto flex h-full w-full max-w-[1600px] items-center gap-2 px-4 sm:gap-3 sm:px-6 xl:px-8">
            <SidebarTrigger className="size-8 shrink-0 text-muted-foreground" aria-label="展开或收起导航" />
            <Separator orientation="vertical" className="hidden h-5 sm:block data-vertical:self-center" />
            <nav aria-label="当前位置" className="min-w-0">
                <ol className="flex items-center gap-2 text-sm">
                    {Input.Group && <><li className="hidden whitespace-nowrap text-muted-foreground sm:block">{Input.Group}</li>
                        <li aria-hidden="true" className="hidden text-muted-foreground sm:block"><ChevronRight className="size-3.5" /></li></>}
                    <li className="min-w-0 truncate font-semibold"><span aria-current="page">{Input.CurrentPage}</span></li>
                </ol>
            </nav>
            <div className="ml-auto flex shrink-0 items-center gap-1 sm:gap-2">
                <div className="w-8 xl:w-48"><ResourceSearch Services={Input.Services} /></div>
                <SourceMenu Mode={Input.Services.Mode} />
                <Button variant="ghost" size="icon" className="text-muted-foreground max-[360px]:hidden" asChild>
                    <Link to={'/events?' + Input.Search.toString()} aria-label="查看事件流"><Bell aria-hidden="true" /></Link>
                </Button>
                <Button variant="ghost" size="icon" className="text-muted-foreground" type="button" onClick={Input.OnThemeToggle}
                    aria-label={Input.Dark ? '切换浅色主题' : '切换深色主题'}>{Input.Dark ? <Sun aria-hidden="true" /> : <Moon aria-hidden="true" />}</Button>
            </div>
        </div>
    </header>;
}

function SourceMenu(Input: Readonly<{ Mode: 'demo' | 'live' }>): ReactNode {
    const IsDemo = Input.Mode === 'demo';
    return <DropdownMenu><DropdownMenuTrigger asChild><Button variant="ghost" type="button" className="h-8 gap-1.5 px-2 text-xs text-muted-foreground" aria-label={`数据源：${IsDemo ? '演示模式' : '真实实例'}`}>
        <Database className="size-3.5" aria-hidden="true" /><span className="sm:hidden">{IsDemo ? '演示' : '真实'}</span><span className="hidden sm:inline">{IsDemo ? '演示模式' : '真实实例'}</span><ChevronDown className="size-3" aria-hidden="true" />
    </Button></DropdownMenuTrigger><DropdownMenuContent align="end" className="w-60"><DropdownMenuLabel>数据来源</DropdownMenuLabel><p className="px-2 pb-2 text-xs leading-5 text-muted-foreground">{IsDemo ? '当前展示示例数据，操作不会影响真实实例。' : '当前连接真实管理接口，操作将作用于该实例。'}</p><DropdownMenuSeparator /><DropdownMenuItem asChild><a href={IsDemo ? '/?source=live' : '/?source=demo'}><Database aria-hidden="true" />{IsDemo ? '切换真实实例' : '打开演示预览'}</a></DropdownMenuItem></DropdownMenuContent></DropdownMenu>;
}

export function PrismMain(Input: Readonly<{ children: ReactNode }>): ReactNode {
    return <main id="main-content" tabIndex={-1} className="@container/content mx-auto w-full max-w-[1600px] min-w-0 flex-1 px-4 pt-5 pb-10 sm:px-6 sm:pt-7 xl:px-8">{Input.children}</main>;
}
