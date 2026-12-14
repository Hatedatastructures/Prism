/** @file 桌面左侧导航与手机导航抽屉。 */
import { useEffect, useState, type ReactNode } from 'react';
import { Menu, X } from 'lucide-react';
import { NavLink } from 'react-router';
import { Button } from '@/Components/ui/button';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/Components/ui/tooltip';
import { Sheet, SheetClose, SheetContent, SheetDescription, SheetTitle, SheetTrigger } from '@/Components/ui/sheet';
import { Navigation } from '../../App/Navigation';
import { WithTime } from '../../Features/TimeRange';

/** @brief 导航组件接收的当前 URL 查询参数。 */
type NavigationInput = Readonly<{ Search: URLSearchParams }>;

export function AppNavigation(
    { Search, OnNavigate, Compact }: NavigationInput & Readonly<{ OnNavigate?: () => void; Compact?: boolean }>,
): ReactNode {
    return (
        <nav className="prism-workspace-nav" aria-label="主导航" id={OnNavigate ? undefined : 'prism-desktop-nav'}>
            {Navigation.map(Group => (
                <div key={Group.Label} className="prism-nav-group" role="group" aria-label={Group.Label}>
                    <p aria-hidden="true">{Group.Label}</p>
                    {Group.Items.map(Item => {
                        const Link = (
                            <NavLink key={Item.Path} to={WithTime(Item.Path, Search)} end
                                className="prism-workspace-link" aria-label={Item.Label} onClick={OnNavigate}>
                                <Item.Icon aria-hidden="true" />
                                <span>{Item.Label}</span>
                            </NavLink>
                        );
                        return Compact ? (
                            <Tooltip key={Item.Path}>
                                <TooltipTrigger asChild>{Link}</TooltipTrigger>
                                <TooltipContent side="right" sideOffset={12}>{Item.Label}</TooltipContent>
                            </Tooltip>
                        ) : Link;
                    })}
                </div>
            ))}
        </nav>
    );
}

export function MobileNavigation({ Search }: NavigationInput): ReactNode {
    const [Open, SetOpen] = useState(false);
    useEffect(() => {
        const Desktop = window.matchMedia('(min-width: 1024px)');
        const CloseOnDesktop = (): void => { if (Desktop.matches) SetOpen(false); };
        Desktop.addEventListener('change', CloseOnDesktop);
        return () => Desktop.removeEventListener('change', CloseOnDesktop);
    }, []);
    return (
        <div className="prism-mobile-nav">
            <Sheet open={Open} onOpenChange={SetOpen}>
                <SheetTrigger asChild>
                    <Button variant="ghost" size="icon" className="prism-chrome-control"
                        aria-label="展开或收起导航">
                        <Menu aria-hidden="true" />
                    </Button>
                </SheetTrigger>
                <SheetContent side="left" showCloseButton={false} aria-modal="true" className="prism-nav-drawer">
                    <div className="prism-drawer-heading">
                        <img src="/PrismMark.svg" alt="" width={26} height={26} />
                        <SheetTitle>主导航</SheetTitle>
                        <SheetDescription className="sr-only">选择 Prism 工作区</SheetDescription>
                        <SheetClose asChild>
                            <Button variant="ghost" size="icon" aria-label="关闭导航" className="ml-auto">
                                <X aria-hidden="true" />
                            </Button>
                        </SheetClose>
                    </div>
                    <AppNavigation Search={Search} OnNavigate={() => SetOpen(false)} />
                </SheetContent>
            </Sheet>
        </div>
    );
}
