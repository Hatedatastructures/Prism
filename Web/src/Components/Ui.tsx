import { useEffect, useId, useLayoutEffect, useRef } from 'react';
import type { ReactNode } from 'react';
import {
    ArrowDownRight,
    ArrowLeft,
    ArrowUpRight,
    ChevronDown,
    Inbox,
    Info,
    LoaderCircle,
} from 'lucide-react';
import { Alert, AlertDescription, AlertTitle } from '@/Components/ui/alert';
import { Badge as ShadcnBadge } from '@/Components/ui/badge';
import { Button } from '@/Components/ui/button';
import {
    Popover,
    PopoverContent,
    PopoverDescription,
    PopoverHeader,
    PopoverTitle,
    PopoverTrigger,
} from '@/Components/ui/popover';
import { Progress } from '@/Components/ui/progress';
import { Skeleton } from '@/Components/ui/skeleton';
import { cn } from '@/lib/utils';
import type { UInt64Value } from '../Services/DataSource';

/** @brief 界面标签和状态使用的语义色调。 */
export type Tone = 'good' | 'warning' | 'danger' | 'info' | 'neutral' | 'accent' | 'mint' | 'blue';

export function FormatCount(Value: UInt64Value | null | undefined): string {
    if (Value === null || Value === undefined) return '—';
    try {
        return new Intl.NumberFormat('zh-CN').format(BigInt(Value));
    } catch {
        return '—';
    }
}

export function FormatBytes(Value: UInt64Value | null | undefined, Precision = 1): string {
    if (Value === null || Value === undefined) return '—';
    let Bytes: bigint;
    try {
        Bytes = typeof Value === 'number' ? BigInt(Math.round(Value)) : BigInt(Value);
    } catch {
        return '—';
    }
    if (Bytes < 0n) return '—';
    const Units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let Divisor = 1n;
    let Index = 0;
    while (Bytes >= Divisor * 1024n && Index < Units.length - 1) {
        Divisor *= 1024n;
        Index += 1;
    }
    const Amount = Number(Bytes / Divisor) + Number(Bytes % Divisor) / Number(Divisor);
    return `${new Intl.NumberFormat('zh-CN', { maximumFractionDigits: Precision }).format(Amount)} ${Units[Index]}`;
}

export function FormatRate(Value: UInt64Value | null | undefined): string {
    if (Value === null || Value === undefined) return '—';
    return `${FormatBytes(Value)}/s`;
}

/** @brief 将已格式化的测量值与单位按 Shadcn 排版层级显示。 */
export function MeasureValue(Input: Readonly<{ Value: string }>): ReactNode {
    const UnitStart = Input.Value.lastIndexOf(' ');
    if (UnitStart < 0) return Input.Value;
    return (
        <>
            {Input.Value.slice(0, UnitStart)}
            <span className="ml-1 text-sm font-medium text-muted-foreground">
                {Input.Value.slice(UnitStart)}
            </span>
        </>
    );
}

/** @brief 使用官方 Popover 容纳统计范围说明。 */
export function ScopePopover(
    Input: Readonly<{
        Label: string;
        Variant?: 'panel' | 'table';
        children: ReactNode;
    }>,
): ReactNode {
    const HeadingId = useId();
    return (
        <Popover>
            <PopoverTrigger asChild>
                <Button
                    variant="ghost"
                    size="sm"
                    type="button"
                    className="h-7 gap-1 text-muted-foreground"
                    title={Input.Label}>
                    <Info aria-hidden="true" /> <span>{Input.Label}</span>
                    {Input.Variant === 'panel' && <ChevronDown aria-hidden="true" />}
                </Button>
            </PopoverTrigger>
            <PopoverContent align={Input.Variant === 'table' ? 'start' : 'end'} aria-labelledby={HeadingId}>
                <PopoverHeader>
                    <PopoverTitle id={HeadingId}>统计说明 · {Input.Label}</PopoverTitle>
                    <PopoverDescription>仅基于当前已载入且可观测的数据范围。</PopoverDescription>
                </PopoverHeader>
                <div className="text-sm leading-6 text-muted-foreground">{Input.children}</div>
            </PopoverContent>
        </Popover>
    );
}

export function CapabilityNotice(
    Input: Readonly<{ Title: string; Detail: string; Compact?: boolean }>,
): ReactNode {
    return (
        <Alert className={cn('items-start', Input.Compact && 'px-3 py-2')}>
            <Info aria-hidden="true" />
            <AlertTitle>{Input.Title}</AlertTitle>
            <AlertDescription>{Input.Detail}</AlertDescription>
        </Alert>
    );
}

export function FormatTime(Value: string | null | undefined, IncludeDate = false): string {
    if (!Value) return '—';
    const DateValue = new Date(Value);
    if (Number.isNaN(DateValue.valueOf())) return '时间不可用';
    return DateValue.toLocaleString(
        'zh-CN',
        IncludeDate
            ? {
                  month: '2-digit',
                  day: '2-digit',
                  hour: '2-digit',
                  minute: '2-digit',
                  second: '2-digit',
                  hour12: false,
              }
            : { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false },
    );
}

type PageHeading = Readonly<{ Title: string; Description?: string; Actions?: ReactNode }>;

export function PageHeader(Input: PageHeading): ReactNode {
    return (
        <header className="page-header flex min-w-0 flex-wrap items-center justify-between gap-x-4 gap-y-2">
            <div className="min-w-0 space-y-1">
                <h1 className="page-title">{Input.Title}</h1>
                {Input.Description && (
                    <p className="max-w-3xl text-[13px] leading-5 text-muted-foreground">{Input.Description}</p>
                )}
            </div>
            {Input.Actions && (
                <div className="flex min-w-0 flex-wrap items-center gap-2">{Input.Actions}</div>
            )}
        </header>
    );
}

/** @brief 页头统一显示标题和页面操作，具体工作面由各任务组织。 */
export function WorkspacePage({
    ClassName,
    MobileView,
    children,
    ...Heading
}: PageHeading & Readonly<{
    ClassName: string;
    MobileView?: 'list' | 'detail';
    children: ReactNode;
}>): ReactNode {
    return (
        <>
            <PageHeader {...Heading} />
            <div className={cn('prism-workspace', ClassName)} data-mobile-view={MobileView}>
                {children}
            </div>
        </>
    );
}

/** @brief 用对象名称的首字符和稳定的标识配色帮助辨认目录项。 */
export function IdentityMark({ Name, Id }: Readonly<{ Name: string; Id: string }>): ReactNode {
    let Hash = 2166136261;
    for (const Character of Id) Hash = Math.imul(Hash ^ Character.charCodeAt(0), 16777619) >>> 0;
    const Initial = Array.from(Name.trim() || Id)[0]?.toUpperCase();
    return <span className="identity-mark" data-tint={Hash % 5} aria-hidden="true">{Initial}</span>;
}

/** @brief 比例图只承载可视化，精确读数和未提供状态由相邻的可见文本提供。 */
export function ShareRing({ Shares, children }: Readonly<{
    Shares: ReadonlyArray<Readonly<{ Key: string; Ratio: number; Color: string }>>;
    children: ReactNode;
}>): ReactNode {
    let Offset = 0;
    return (
        <div className="share-ring">
            <svg viewBox="0 0 100 100" aria-hidden="true">
                <circle cx="50" cy="50" r="43" stroke="var(--line)" />
                {Shares.map(({ Key, Ratio, Color }) => {
                    if (!Number.isFinite(Ratio) || Ratio <= 0 || Offset >= 1) return null;
                    const Start = Offset;
                    const Length = Math.min(1 - Start, Ratio);
                    Offset += Length;
                    const Gap = Length < 1 ? Math.min(.009, Length / 5) : 0;
                    return (
                        <circle key={Key} cx="50" cy="50" r="43" pathLength="1" stroke={Color}
                            strokeDasharray={`${Length - Gap} ${1 - Length + Gap}`}
                            strokeDashoffset={-Start - Gap / 2} />
                    );
                })}
            </svg>
            <div>{children}</div>
        </div>
    );
}

export function SectionHeading(
    Input: Readonly<{ Title: string; Detail?: string; Action?: ReactNode; ClassName?: string }>,
): ReactNode {
    return (
        <div className={cn('flex min-w-0 items-start justify-between gap-4', Input.ClassName)}>
            <div className="min-w-0 space-y-1">
                <h2 className="text-base font-semibold tracking-tight">{Input.Title}</h2>
                {Input.Detail && <p className="text-sm text-muted-foreground">{Input.Detail}</p>}
            </div>
            {Input.Action && <div className="shrink-0">{Input.Action}</div>}
        </div>
    );
}

export function MobileMasterBack(Input: Readonly<{ Label: string; OnClick: () => void }>): ReactNode {
    const ButtonRef = useRef<HTMLButtonElement>(null);
    useEffect(() => {
        if (!window.matchMedia('(max-width: 767px)').matches) return;
        const Active = document.activeElement;
        if (
            !(Active instanceof HTMLElement) ||
            Active === document.body ||
            !Active.isConnected ||
            Active.getClientRects().length === 0
        )
            ButtonRef.current?.focus();
    }, []);
    return (
        <Button
            ref={ButtonRef}
            className="mobile-master-back"
            variant="outline"
            size="sm"
            type="button"
            onClick={Input.OnClick}>
            <ArrowLeft aria-hidden="true" />
            {Input.Label}
        </Button>
    );
}

/** @brief 视图提交后立即交接焦点，避免延迟回调打断用户随后的输入。 */
export function useMobileMasterFocus(View: 'list' | 'detail'): void {
    const PreviousView = useRef(View);
    useLayoutEffect(() => {
        if (PreviousView.current === View) return;
        PreviousView.current = View;
        if (!window.matchMedia('(max-width: 767px)').matches) return;
        const Target = View === 'detail' ? '.mobile-master-back' : '[data-mobile-master-list]';
        document.querySelector<HTMLElement>(Target)?.focus();
    }, [View]);
}

/** @brief 工作面拥有背景和边界，内部章节仅保留标题及内容层级。 */
export function Panel(
    Input: Readonly<{
        Title?: string;
        Subtitle?: string;
        Action?: ReactNode;
        children: ReactNode;
        ClassName?: string;
        Variant?: 'surface' | 'section';
        HeadingLevel?: 2 | 3;
    }>,
): ReactNode {
    const Heading = Input.HeadingLevel === 3 ? 'h3' : 'h2';
    const IsSection = Input.Variant === 'section';
    return (
        <section
            aria-label={Input.Title}
            className={cn(
                'surface min-w-0',
                !IsSection && 'prism-panel rounded-lg border bg-card text-card-foreground',
                Input.ClassName,
            )}>
            {(Input.Title || Input.Subtitle || Input.Action) && (
                <header
                    className={cn(
                        'flex min-w-0 items-start justify-between gap-4',
                        IsSection ? 'pb-3' : 'prism-panel-heading',
                    )}>
                    <div className="min-w-0 space-y-1">
                        {Input.Title && (
                            <Heading className="text-[14px] font-semibold leading-snug">{Input.Title}</Heading>
                        )}
                        {Input.Subtitle && (
                            <p
                                className={cn(
                                    'text-muted-foreground',
                                    IsSection ? 'text-sm' : 'text-[0.8125rem]',
                                )}>
                                {Input.Subtitle}
                            </p>
                        )}
                    </div>
                    {Input.Action && <div className="shrink-0">{Input.Action}</div>}
                </header>
            )}
            <div className={cn('min-w-0', !IsSection && 'prism-panel-body')}>{Input.children}</div>
        </section>
    );
}

function BadgePresentation(
    ToneValue: Tone,
): Readonly<{ Variant: 'default' | 'secondary' | 'outline' | 'destructive'; ClassName: string }> {
    if (ToneValue === 'good' || ToneValue === 'mint')
        return { Variant: 'outline', ClassName: 'border-success/25 bg-success-surface text-success' };
    if (ToneValue === 'warning')
        return { Variant: 'outline', ClassName: 'border-warning/25 bg-warning-surface text-warning' };
    if (ToneValue === 'danger')
        return { Variant: 'outline', ClassName: 'border-danger/25 bg-danger-surface text-danger' };
    if (ToneValue === 'info' || ToneValue === 'blue')
        return { Variant: 'outline', ClassName: 'border-info/25 bg-info-surface text-info' };
    if (ToneValue === 'accent') return { Variant: 'default', ClassName: '' };
    return { Variant: 'secondary', ClassName: '' };
}

/** @brief 状态标签使用官方 Badge 的 variants，业务 Tone 仅映射为语义状态。 */
export function Badge(
    Input: Readonly<{ children: ReactNode; Tone?: Tone; Dot?: boolean; ClassName?: string }>,
): ReactNode {
    const Presentation = BadgePresentation(Input.Tone ?? 'neutral');
    return (
        <ShadcnBadge
            variant={Presentation.Variant}
            className={cn('gap-1.5', Presentation.ClassName, Input.ClassName)}>
            {Input.Dot && <span className="size-1.5 rounded-full bg-current" aria-hidden="true" />}
            {Input.children}
        </ShadcnBadge>
    );
}

export function StatusBadge(Input: Readonly<{ Label: string; Tone?: Tone }>): ReactNode {
    return (
        <Badge Tone={Input.Tone ?? ToneForState(Input.Label)} Dot ClassName="prism-state">
            {Input.Label}
        </Badge>
    );
}

export function ToneForState(Value: string): Tone {
    const State = Value.toLocaleLowerCase();
    if (
        [
            'healthy',
            'active',
            'running',
            'ok',
            'ready',
            '运行中',
            '活动中',
            '接收中',
            '就绪',
            '已就绪',
            '健康',
            '正常',
            '已完成',
            '有效',
        ].includes(State)
    )
        return 'good';
    if (
        [
            'degraded',
            'draining',
            'warning',
            'accepted',
            'pending',
            '降级',
            '排空中',
            '等待中',
            '处理中',
        ].includes(State)
    )
        return 'warning';
    if (['unhealthy', 'failed', 'rejected', 'error', 'revoked', '异常', '失败', '已撤销'].includes(State))
        return 'danger';
    if (['info', 'debug', 'completed', '已结束'].includes(State)) return 'info';
    return 'neutral';
}

function ToneText(ToneValue: Tone | undefined): string {
    if (ToneValue === 'good' || ToneValue === 'mint') return 'text-success';
    if (ToneValue === 'warning') return 'text-warning';
    if (ToneValue === 'danger') return 'text-destructive';
    if (ToneValue === 'info' || ToneValue === 'blue') return 'text-info';
    return 'text-primary';
}

export function Metric(
    Input: Readonly<{
        Label: string;
        Value: string;
        Unit?: string;
        Hint?: string;
        Tone?: Tone;
        Delta?: string;
        Icon?: ReactNode;
        OnClick?: () => void;
        ClassName?: string;
        TrendValues?: readonly number[];
        TrendLabel?: string;
    }>,
): ReactNode {
    const Content = (
        <>
            <div className="flex min-w-0 items-start gap-3">
                {Input.Icon && (
                    <span className="flex size-9 shrink-0 items-center justify-center rounded-md bg-muted text-muted-foreground [&_svg]:size-4">
                        {Input.Icon}
                    </span>
                )}
                <div className="min-w-0 flex-1">
                    <div className="flex min-w-0 items-start justify-between gap-2">
                        <span className="text-sm font-medium text-muted-foreground">{Input.Label}</span>
                        <div className="flex min-w-0 items-baseline gap-1 text-right">
                            <strong className="break-words text-xl font-semibold tracking-tight tabular-nums">
                                {Input.Value}
                            </strong>
                            {Input.Unit && (
                                <small className="text-sm text-muted-foreground">{Input.Unit}</small>
                            )}
                            {Input.Delta && (
                                <span className={cn('text-xs font-medium', ToneText(Input.Tone))}>
                                    {Input.Delta}
                                </span>
                            )}
                        </div>
                    </div>
                    {Input.Hint && <p className="mt-1 text-xs text-muted-foreground">{Input.Hint}</p>}
                </div>
            </div>
            {Input.TrendValues && (
                <div className={cn('mt-4 h-8', ToneText(Input.Tone))}>
                    <TrendMini Values={Input.TrendValues} Label={Input.TrendLabel ?? `${Input.Label} 趋势`} />
                </div>
            )}
        </>
    );
    const ClassName = cn(
        'min-w-0 rounded-lg border bg-card p-3 text-left text-card-foreground shadow-sm',
        Input.OnClick &&
            'transition-colors hover:bg-muted/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
        Input.ClassName,
    );
    return Input.OnClick ? (
        <button className={ClassName} type="button" onClick={Input.OnClick}>
            {Content}
        </button>
    ) : (
        <div className={ClassName}>{Content}</div>
    );
}

export function TrendMini(
    Input: Readonly<{ Values: readonly number[]; Tone?: Tone; Label: string }>,
): ReactNode {
    const FillId = useId();
    if (Input.Values.length < 2) return null;
    const Width = 72,
        Height = 25;
    const Min = Math.min(...Input.Values),
        Max = Math.max(...Input.Values),
        Range = Max - Min || 1;
    const Coordinates = Input.Values.map((Value, Index) => ({
        X: (Index / (Input.Values.length - 1)) * Width,
        Y: Height - 3 - ((Value - Min) / Range) * (Height - 8),
    }));
    const Points = Coordinates.map(Point => `${Point.X},${Point.Y}`).join(' ');
    const First = Coordinates[0] ?? { X: 0, Y: Height - 3 },
        Last = Coordinates.at(-1) ?? First;
    return (
        <svg
            className="size-full"
            viewBox={`0 0 ${Width} ${Height}`}
            preserveAspectRatio="none"
            role="img"
            aria-label={Input.Label}>
            <defs>
                <linearGradient id={FillId} x1="0" y1="0" x2="0" y2="1">
                    <stop stopColor="currentColor" stopOpacity=".22" />
                    <stop offset="1" stopColor="currentColor" stopOpacity=".01" />
                </linearGradient>
            </defs>
            <polygon points={`${First.X},${Height} ${Points} ${Last.X},${Height}`} fill={`url(#${FillId})`} />
            <polyline
                points={Points}
                fill="none"
                stroke="currentColor"
                strokeWidth="1.8"
                vectorEffect="non-scaling-stroke"
                strokeLinecap="round"
                strokeLinejoin="round"
            />
        </svg>
    );
}

export function ProgressBar(Input: Readonly<{ Value: number; Tone?: Tone; Label: string }>): ReactNode {
    const Value = Math.max(0, Math.min(100, Input.Value));
    return (
        <Progress
            value={Value}
            aria-label={Input.Label}
            className={cn('progress', ToneText(Input.Tone), '[&_[data-slot=progress-indicator]]:bg-current')}
        />
    );
}

export function EmptyState(
    Input: Readonly<{ Title: string; Detail: string; Action?: ReactNode; Variant?: 'inline' | 'standalone' }>,
): ReactNode {
    return (
        <div
            className={cn(
                'flex flex-col items-center px-4 text-center',
                Input.Variant === 'standalone' ? 'rounded-lg border bg-card py-10' : 'py-5',
            )}>
            <Inbox className="mb-2 size-6 text-muted-foreground" strokeWidth={1.5} aria-hidden="true" />
            <strong className="text-sm font-medium">{Input.Title}</strong>
            <p className="mt-1 max-w-md text-sm text-muted-foreground">{Input.Detail}</p>
            {Input.Action && <div className="mt-4">{Input.Action}</div>}
        </div>
    );
}

export function QueryState(
    Input: Readonly<{
        Pending: boolean;
        Error: Error | null | undefined;
        Label: string;
        HasData: boolean;
        Children: ReactNode;
        Empty?: ReactNode;
        Retry?: () => void;
        Retrying?: boolean;
    }>,
): ReactNode {
    if (Input.Pending && !Input.HasData)
        return (
            <div className="space-y-3" role="status" aria-label={`正在载入${Input.Label}`}>
                <div className="flex items-center gap-2 text-sm text-muted-foreground">
                    <LoaderCircle className="size-4 animate-spin" aria-hidden="true" />
                    正在载入{Input.Label}…
                </div>
                <Skeleton className="h-28 w-full" />
                <Skeleton className="h-28 w-full" />
            </div>
        );
    const RetryAction = Input.Retry && (
        <Button
            type="button"
            variant="outline"
            size="sm"
            className="col-start-2 mt-2 w-fit"
            disabled={Input.Retrying}
            onClick={Input.Retry}>
            {Input.Retrying ? (
                <>
                    <LoaderCircle className="animate-spin" aria-hidden="true" />
                    正在重试
                </>
            ) : (
                '重试读取'
            )}
        </Button>
    );
    if (Input.Error && !Input.HasData)
        return (
            <Alert variant="destructive">
                <Info aria-hidden="true" />
                <AlertTitle>{Input.Label}暂时无法载入</AlertTitle>
                <AlertDescription>{Input.Error.message}</AlertDescription>
                {RetryAction}
            </Alert>
        );
    return (
        <>
            {Input.Error && Input.HasData && (
                <Alert>
                    <Info aria-hidden="true" />
                    <AlertTitle>{Input.Label}刷新失败</AlertTitle>
                    <AlertDescription>当前仍显示上次成功读取的数据。</AlertDescription>
                    {RetryAction}
                </Alert>
            )}
            {Input.Children}
        </>
    );
}

export function LoadMoreButton(
    Input: Readonly<{ HasMore: boolean; Busy: boolean; OnLoad: () => void }>,
): ReactNode {
    if (!Input.HasMore) return null;
    return (
        <div className="flex justify-center pt-4">
            <Button type="button" variant="outline" disabled={Input.Busy} onClick={Input.OnLoad}>
                {Input.Busy ? (
                    <LoaderCircle className="animate-spin" aria-hidden="true" />
                ) : (
                    <ChevronDown aria-hidden="true" />
                )}
                {Input.Busy ? '正在载入' : '载入更多'}
            </Button>
        </div>
    );
}

export function DirectionValue(
    Input: Readonly<{ Value: string; Direction: 'up' | 'down'; Label: string }>,
): ReactNode {
    const Icon = Input.Direction === 'up' ? ArrowUpRight : ArrowDownRight;
    return (
        <span
            className={cn(
                'inline-flex items-center gap-1 text-xs font-medium',
                Input.Direction === 'up' ? 'text-chart-up' : 'text-chart-down',
            )}
            aria-label={`${Input.Label} ${Input.Value}`}>
            <Icon aria-hidden="true" />
            {Input.Value}
        </span>
    );
}

export function CopyValue(Input: Readonly<{ Value: string; Label?: string }>): ReactNode {
    return (
        <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs" title={Input.Value}>
            {Input.Label ?? Input.Value}
        </code>
    );
}

export function FilterBar(Input: Readonly<{ children: ReactNode; ClassName?: string }>): ReactNode {
    return (
        <div
            className={cn(
                'flex flex-wrap items-end gap-3 rounded-lg border bg-muted/30 p-3',
                Input.ClassName,
            )}>
            {Input.children}
        </div>
    );
}
