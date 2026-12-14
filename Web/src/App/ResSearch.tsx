/** @file 基于 Shadcn CommandDialog 的 Prism 全局资源搜索。 */
import { useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ArrowLeftRight, ContactRound, CornerDownLeft, Cpu, Search } from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { useNavigate, useSearchParams } from 'react-router';
import { Button } from '@/Components/ui/button';
import {
    Command,
    CommandDialog,
    CommandEmpty,
    CommandGroup,
    CommandInput,
    CommandItem,
    CommandList,
    CommandSeparator,
    CommandShortcut,
} from '@/Components/ui/command';
import type { AdminServices } from './AdminSvc';
import { Navigation } from './Navigation';
import { WithTime } from '../Features/TimeRange';

/** @brief 搜索结果展示和跳转所需的字段。 */
type SearchEntry = Readonly<{ Id: string; Label: string; Detail: string; Path: string; Icon: LucideIcon }>;
/** @brief 从导航表生成可搜索的页面条目。 */
const Pages: readonly SearchEntry[] = Navigation.flatMap(Group =>
    Group.Items.map(({ Path, Label, Description, Icon }) => ({ Id: Path, Path, Label, Detail: Description, Icon })),
);

/**
 * @brief 搜索页面以及服务端开放的资源。
 * @param Input 当前数据源。
 * @return 全局搜索按钮和对话框。
 */
export function ResSearch(Input: Readonly<{ Services: AdminServices }>): ReactNode {
    const [Open, SetOpen] = useState(false);
    const [Text, SetText] = useState('');
    const [Debounced, SetDebounced] = useState('');
    const Trigger = useRef<HTMLButtonElement>(null);
    const FocusRestore = useRef<HTMLElement | null>(null);
    const Navigate = useNavigate();
    const [Params] = useSearchParams();
    const CaptureFocus = (): void => {
        const Active = document.activeElement;
        FocusRestore.current =
            Active instanceof HTMLElement && Active !== document.body ? Active : Trigger.current;
    };
    const SetDialogOpen = (Value: boolean): void => {
        if (Value) {
            CaptureFocus();
        }
        SetOpen(Value);
    };
    useEffect(() => {
        const Timer = window.setTimeout(() => SetDebounced(Text.trim()), 250);
        return () => window.clearTimeout(Timer);
    }, [Text]);
    useEffect(() => {
        const Shortcut = (Event: KeyboardEvent): void => {
            if (Event.isComposing || Event.repeat || Event.altKey ||
                Event.key.toLowerCase() !== 'k' || !(Event.ctrlKey || Event.metaKey)) {
                return;
            }
            Event.preventDefault();
            SetOpen(Value => {
                if (!Value) {
                    CaptureFocus();
                }
                return !Value;
            });
        };
        document.addEventListener('keydown', Shortcut);
        return () => document.removeEventListener('keydown', Shortcut);
    }, []);
    const Bootstrap = useQuery({
        queryKey: ['operations', 'bootstrap-identity', Input.Services.Mode],
        queryFn: () => Input.Services.Data.GetBootstrap({ Fresh: true }),
        retry: false,
        staleTime: 1_000,
        refetchInterval: Input.Services.Mode === 'live' ? 5_000 : false,
        refetchIntervalInBackground: false,
        refetchOnWindowFocus: true,
    });
    const SearchAvailable = Bootstrap.data?.Capabilities.includes('search.read') === true && !Bootstrap.error;
    const Query = useQuery({
        queryKey: ['operations', 'resource-search', Bootstrap.data?.InstanceKey,
            Bootstrap.data?.ProcessId, Bootstrap.data?.Incarnation, Debounced],
        enabled: Open && Debounced.length > 0 && SearchAvailable,
        staleTime: 5_000,
        retry: false,
        queryFn: ({ signal }) => {
            if (!Input.Services.Data.Search) {
                throw new Error('当前实例尚未提供全局资源搜索，请进入对应清单筛选');
            }
            return Input.Services.Data.Search(Debounced, signal);
        },
    });
    const Select = (Path: string): void => {
        SetOpen(false);
        Navigate(WithTime(Path, Params));
    };
    const Keyword = Text.trim().toLowerCase();
    const PageMatches = Pages.filter(Entry =>
        `${Entry.Label} ${Entry.Detail}`.toLowerCase().includes(Keyword),
    );
    const Resources: readonly SearchEntry[] = Keyword !== Debounced.toLowerCase() ? [] :
        Query.data?.map(Entry => ({
            ...Entry,
            Id: `${Entry.Kind}:${Entry.Id}`,
            Detail:
                Entry.Kind === 'worker'
                    ? `${Entry.Detail} · 当前 Worker 槽位`
                    : Entry.Kind === 'account'
                      ? `${Entry.Detail} · 查看当前账户`
                      : Entry.Detail,
            Icon: Entry.Kind === 'worker' ? Cpu : Entry.Kind === 'account' ? ContactRound : ArrowLeftRight,
        })) ?? [];
    const Status = !Debounced
        ? '输入关键字搜索页面和资源'
        : Bootstrap.error
          ? '无法确认服务端搜索能力；仍可搜索页面'
          : !SearchAvailable
            ? '当前实例未开放全局资源搜索；仍可搜索页面'
            : Query.isError
              ? Query.error.message
              : Query.isFetching || Keyword !== Debounced.toLowerCase()
                ? '正在搜索服务端资源…'
                : `${Resources.length} 条服务端结果`;
    return (
        <>
            <Button
                ref={Trigger}
                type="button"
                variant="ghost"
                className="prism-search-button size-8 px-0 sm:w-40 sm:justify-start sm:px-2.5"
                onClick={() => SetDialogOpen(true)}
                aria-label="搜索或跳转"
                title="搜索或跳转 (Ctrl + K)"
                aria-keyshortcuts="Control+K Meta+K">
                <Search strokeWidth={1.8} aria-hidden="true" />
                <span className="hidden sm:inline">搜索或跳转</span>
                <CommandShortcut className="prism-keycap ml-auto hidden sm:inline">
                    Ctrl K
                </CommandShortcut>
            </Button>
            <CommandDialog
                className="prism-command-dialog"
                open={Open}
                onOpenChange={SetDialogOpen}
                onCloseAutoFocus={Event => {
                    Event.preventDefault();
                    const Target = FocusRestore.current?.isConnected ? FocusRestore.current : Trigger.current;
                    Target?.focus();
                    FocusRestore.current = null;
                }}
                title="搜索资源"
                description="搜索 Prism 页面和服务端资源。">
                <Command loop label="资源搜索关键字" shouldFilter={false}>
                    <CommandInput
                        value={Text}
                        onValueChange={SetText}
                        placeholder="搜索账户、Worker、Session 或页面…"
                        aria-label="资源搜索关键字"
                    />
                    <CommandList>
                        <CommandEmpty>
                            {Debounced && !SearchAvailable
                                ? '服务端未开放全局搜索；请尝试页面名称。'
                                : '没有匹配资源，尝试名称、ID、来源或目标地址。'}
                        </CommandEmpty>
                        {PageMatches.length > 0 && (
                            <CommandGroup heading={Keyword ? '匹配页面' : '跳转到页面'}>
                                {PageMatches.map(Entry => (
                                    <SearchItem Value={Entry} OnSelect={Select} key={Entry.Id} />
                                ))}
                            </CommandGroup>
                        )}
                        {PageMatches.length > 0 && Resources.length > 0 && <CommandSeparator />}
                        {Resources.length > 0 && (
                            <CommandGroup heading="服务端资源">
                                {Resources.map(Entry => (
                                    <SearchItem Value={Entry} OnSelect={Select} key={Entry.Id} />
                                ))}
                            </CommandGroup>
                        )}
                    </CommandList>
                    <div className="border-t px-3 py-2 text-xs text-muted-foreground" role="status">
                        {Status}
                    </div>
                </Command>
            </CommandDialog>
        </>
    );
}

/**
 * @brief 显示搜索结果并在选择时打开对应页面。
 * @param Input 搜索结果和选择时调用的函数。
 * @return 搜索结果条目。
 */
function SearchItem(Input: Readonly<{ Value: SearchEntry; OnSelect: (Path: string) => void }>): ReactNode {
    const Entry = Input.Value;
    return (
        <CommandItem value={Entry.Id} onSelect={() => Input.OnSelect(Entry.Path)}>
            <span className="prism-command-icon" aria-hidden="true"><Entry.Icon strokeWidth={1.85} /></span>
            <span className="min-w-0 flex-1">
                <strong className="block truncate font-medium">{Entry.Label}</strong>
                <small className="block truncate text-muted-foreground">{Entry.Detail}</small>
            </span>
            <CommandShortcut className="prism-command-enter" aria-hidden="true"><CornerDownLeft /></CommandShortcut>
        </CommandItem>
    );
}
