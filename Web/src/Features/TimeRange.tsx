import { useMemo } from 'react';
import type { ReactNode } from 'react';
import { useSearchParams } from 'react-router';
import { useQuery } from '@tanstack/react-query';
import { CalendarRange } from 'lucide-react';
import { Input } from '@/Components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/Components/ui/select';
import { useAdminServices, useBootstrapIdentity } from './UseOps';
import type { HistoryMetric, HistoryScope } from '../Services/DataSource';
import { ResourceDestination } from '../Api/ResNav';
import { ResolveTimeRange, TimeRanges as Ranges } from '../Api/TimeRange';

/**
 * @brief 根据路由查询参数解析当前历史时间范围。
 * @return 时间范围、有效状态和缓存键。
 */
export function useTimeRange(AnchorMs?: number) {
    const [Params] = useSearchParams();
    const Range = Params.get('range') ?? '15m';
    const From = Params.get('from') ?? '',
        To = Params.get('to') ?? '';
    return useMemo(
        () => ResolveTimeRange({ Range, From, To, Now: AnchorMs ?? Date.now() }),
        [Range, From, To, AnchorMs],
    );
}
/**
 * @brief 显示历史范围选择器或当前能力状态。
 * @param ErrorId 多个选择器同时存在时区分各自的错误说明。
 * @return 时间范围控制组件。
 */
export function TimeRangeControl({ ErrorId = 'time-range-error' }: Readonly<{ ErrorId?: string }>): ReactNode {
    const [Params, SetParams] = useSearchParams();
    const Services = useAdminServices();
    const Bootstrap = useBootstrapIdentity();
    const Range = Params.get('range') ?? '15m';
    const Resolved = useTimeRange();
    const HistoryAvailable =
        Services.Mode === 'demo' || Bootstrap.data?.Capabilities.includes('history.read') === true;
    function Update(Key: string, Value: string): void {
        const Next = new URLSearchParams(Params);
        if (Value) Next.set(Key, Value);
        else Next.delete(Key);
        if (Key === 'range' && Value === 'custom' && (!Next.has('from') || !Next.has('to'))) {
            const Now = Date.now();
            const ParsedFrom = Next.has('from') ? Date.parse(Next.get('from') ?? '') : Number.NaN;
            const ParsedTo = Next.has('to') ? Date.parse(Next.get('to') ?? '') : Number.NaN;
            if (!Next.has('from')) {
                const End = Number.isFinite(ParsedTo) ? ParsedTo : Now;
                Next.set('from', new Date(End - 3_600_000).toISOString());
            }
            if (!Next.has('to')) {
                const End = Number.isFinite(ParsedFrom) && ParsedFrom >= Now ? ParsedFrom + 3_600_000 : Now;
                Next.set('to', new Date(End).toISOString());
            }
        }
        SetParams(Next, { replace: true });
    }
    if (
        Services.Mode === 'live' &&
        (!HistoryAvailable || Bootstrap.error || (Bootstrap.isPending && !Bootstrap.data))
    ) {
        const Label = Bootstrap.error
            ? '无法确认历史范围'
            : Bootstrap.isPending && !Bootstrap.data
              ? '正在确认历史范围'
              : '窗口历史未开放';
        return (
            <span
                className="inline-flex h-8 items-center gap-2 rounded-md border px-2.5 text-xs text-muted-foreground"
                role="status"
                title="当前时间范围只影响历史曲线，不会筛选清单。">
                <CalendarRange size={15} aria-hidden="true" />
                <span>{Label}</span>
            </span>
        );
    }
    return (
        <div className="flex min-w-0 flex-wrap items-center gap-2">
            <Select value={Range} onValueChange={Value => Update('range', Value)}>
                <SelectTrigger aria-label="分析时间范围" className="w-[8.5rem] bg-card">
                    <span className="flex min-w-0 items-center gap-1.5">
                        <CalendarRange className="size-3.5 text-muted-foreground" aria-hidden="true" />
                        <SelectValue />
                    </span>
                </SelectTrigger>
                <SelectContent>
                    {Ranges.map(Value => (
                        <SelectItem key={Value.Id} value={Value.Id}>
                            {Value.Label}
                        </SelectItem>
                    ))}
                    <SelectItem value="custom">自定义区间</SelectItem>
                </SelectContent>
            </Select>
            {Range === 'custom' && (
                <>
                    <Input
                        className="w-auto"
                        type="datetime-local"
                        aria-label="开始时间"
                        aria-invalid={Resolved.InvalidReason ? true : undefined}
                        aria-describedby={Resolved.InvalidReason ? ErrorId : undefined}
                        value={LocalValue(Params.get('from'))}
                        onChange={Event =>
                            Update(
                                'from',
                                Event.target.value ? new Date(Event.target.value).toISOString() : '',
                            )
                        }
                    />
                    <span className="text-xs text-muted-foreground">至</span>
                    <Input
                        className="w-auto"
                        type="datetime-local"
                        aria-label="结束时间"
                        aria-invalid={Resolved.InvalidReason ? true : undefined}
                        aria-describedby={Resolved.InvalidReason ? ErrorId : undefined}
                        value={LocalValue(Params.get('to'))}
                        onChange={Event =>
                            Update('to', Event.target.value ? new Date(Event.target.value).toISOString() : '')
                        }
                    />
                </>
            )}
            {Resolved.InvalidReason && (
                <span id={ErrorId} className="text-xs text-destructive" role="alert">
                    {Resolved.InvalidReason}
                </span>
            )}
        </div>
    );
}
/**
 * @brief 将时间转换为本地日期时间输入框的值。
 * @param Value 可解析的时间文本，或空值。
 * @return 本地日期时间文本；空值或无效时间返回空字符串。
 */
function LocalValue(Value: string | null): string {
    if (!Value) return '';
    const DateValue = new Date(Value);
    if (!Number.isFinite(DateValue.getTime())) return '';
    return new Date(DateValue.getTime() - DateValue.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}
/**
 * @brief 按当前时间范围查询历史数据。
 * @param Scope 历史数据所属范围。
 * @param Key 范围内的资源键。
 * @param Metric 指标名称，默认为流量。
 * @param Enabled 是否启用查询。
 * @param Identity 资源身份，防止复用同号槽位的历史缓存。
 * @return 历史查询状态；无效范围时不发起查询，相对范围在真实模式下刷新。
 */
export function useHistory(
    Scope: HistoryScope, Key = '', Metric: HistoryMetric = 'traffic', Enabled = true, Identity = '',
) {
    const Services = useAdminServices(),
        Range = useTimeRange();
    return useQuery({
        queryKey: ['operations', 'history', Scope, Key, Metric, Range.Key, Identity],
        enabled: Range.Valid && Enabled,
        queryFn: ({ signal }) => {
            if (!Services.Data.GetHistory)
                throw new Error('当前数据源尚未提供窗口历史；不会用累计 P95 或演示样本代替');
            const To = Range.Fixed ? Range.To : new Date().toISOString();
            const WindowMs = Date.parse(Range.To) - Date.parse(Range.From);
            return Services.Data.GetHistory({
                Scope,
                Key,
                Metric,
                From: Range.Fixed ? Range.From : new Date(Date.parse(To) - WindowMs).toISOString(),
                To,
                MaxPoints: 1200,
            }, signal);
        },
        refetchInterval: !Range.Fixed && (Services.Mode === 'live' || Scope === 'process') ? 5000 : false,
        refetchIntervalInBackground: false,
        refetchOnWindowFocus: !Range.Fixed,
        retry: false,
    });
}
/**
 * @brief 为目标路径保留适用的时间和数据源参数。
 * @param Path 目标路径。
 * @param Params 当前查询参数。
 * @return 合并后的目标路径。
 */
export function WithTime(Path: string, Params: URLSearchParams): string {
    const Target = ResourceDestination(Path, Params);
    return typeof Target === 'string' ? Target : Path;
}
