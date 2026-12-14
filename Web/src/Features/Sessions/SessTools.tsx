import { useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { ArrowDownWideNarrow, ListFilter, X } from 'lucide-react';
import { RadioGroup } from 'radix-ui';
import { SearchField } from '@/Components/ResControl';
import { Button } from '@/Components/ui/button';
import {
    DropMenu,
    DropdownMenuContent,
    DropdownMenuRadioGroup,
    DropdownMenuRadioItem,
    DropdownMenuTrigger,
} from '@/Components/ui/DropMenu';
import { Popover, PopoverContent, PopoverTrigger } from '@/Components/ui/popover';

/** @brief 会话列表的载入顺序及流量排序选项。 */
export type TrafficOrder = 'loaded' | 'up' | 'down';
/** @brief 会话列表过滤器写入 URL 的参数键。 */
type FilterKey = 'q' | 'protocol' | 'state' | 'traffic_order' | 'worker' | 'account';
const States = [
    { Value: 'all', Label: '全部状态' },
    { Value: 'active', Label: '活动中' },
    { Value: 'draining', Label: '排空中' },
    { Value: 'closed', Label: '已结束' },
] as const;
const SortLabels: Readonly<Record<TrafficOrder, string>> = {
    loaded: '载入顺序',
    down: '下行量优先',
    up: '上行量优先',
};

export function SessionTools(
    Input: Readonly<{
        Search: string;
        Protocol: string;
        Worker: string;
        Account: string;
        Protocols: readonly string[];
        State: string;
        Order: TrafficOrder;
        Demo: boolean;
        OnChange: (Key: FilterKey, Value: string) => void;
        OnReset: () => void;
    }>,
): ReactNode {
    const FilterTrigger = useRef<HTMLButtonElement>(null);
    const [Open, SetOpen] = useState(false);
    const [OpenProtocols, SetOpenProtocols] = useState<readonly string[]>([]);
    const ProtocolActive = Input.Protocol !== 'all';
    const StateActive = Input.State !== 'all';
    const Filters = Number(ProtocolActive) + Number(StateActive) + Number(!!Input.Worker) + Number(!!Input.Account);
    const StateOptions = Input.Demo ? States : States.slice(0, 2);
    const StateLabel = States.find(Option => Option.Value === Input.State)?.Label;
    const ProtocolOptions = [...new Set([...OpenProtocols, ...Input.Protocols])].sort();
    const Clear = (Key: 'protocol' | 'state' | 'account' | 'worker'): void => {
        Input.OnChange(Key, '');
        FilterTrigger.current?.focus();
    };
    return (
        <div className="traffic-toolbar traffic-session-toolbar" role="group" aria-label="连接筛选">
            <div className="traffic-toolbar-main">
                <SearchField
                    Label="搜索 Session"
                    ClassName="traffic-session-search"
                    Value={Input.Search}
                    OnValueChange={Value => Input.OnChange('q', Value)}
                    Placeholder="ID、地址或账户"
                />
                <div className="traffic-toolbar-actions">
                    <Popover open={Open} onOpenChange={Value => {
                        if (Value) SetOpenProtocols(Input.Protocols);
                        SetOpen(Value);
                    }}>
                        <PopoverTrigger asChild>
                            <Button ref={FilterTrigger} variant="ghost" className="traffic-tool" data-active={Filters > 0}
                                aria-description={Filters ? `已应用 ${Filters} 项筛选` : undefined}>
                                <ListFilter strokeWidth={1.8} aria-hidden="true" />
                                筛选
                                {Filters > 0 && <span className="traffic-tool-count" aria-hidden="true">{Filters}</span>}
                            </Button>
                        </PopoverTrigger>
                        <PopoverContent
                            align="end"
                            sideOffset={8}
                            collisionPadding={12}
                            className="traffic-filter-popover"
                            aria-label="连接筛选条件">
                            <header className="traffic-filter-heading">
                                <h2>筛选连接</h2>
                                {Filters > 0 && (
                                    <Button variant="ghost" size="sm" onClick={() => {
                                        Input.OnReset();
                                        SetOpen(false);
                                    }}>
                                        清除筛选
                                    </Button>
                                )}
                            </header>
                            <div className="traffic-filter-options">
                                <div>
                                    <p>协议</p>
                                    <RadioGroup.Root value={Input.Protocol} aria-label="按协议筛选"
                                        onValueChange={Value => Input.OnChange('protocol', Value)}>
                                        <RadioGroup.Item value="all">全部协议</RadioGroup.Item>
                                        {ProtocolOptions.map(Value => <RadioGroup.Item key={Value} value={Value}>{Value}</RadioGroup.Item>)}
                                    </RadioGroup.Root>
                                </div>
                                <div>
                                    <p>状态</p>
                                    <RadioGroup.Root value={Input.State} aria-label="按 Session 状态筛选"
                                        onValueChange={Value => Input.OnChange('state', Value)}>
                                        {StateOptions.map(Option => (
                                            <RadioGroup.Item key={Option.Value} value={Option.Value}>{Option.Label}</RadioGroup.Item>
                                        ))}
                                    </RadioGroup.Root>
                                </div>
                            </div>
                        </PopoverContent>
                    </Popover>
                    <DropMenu>
                        <DropdownMenuTrigger asChild>
                            <Button variant="ghost" className="traffic-tool"
                                aria-label={Input.Order === 'loaded' ? '已载入连接排序' : `已载入连接排序 · ${SortLabels[Input.Order]}`}
                                data-active={Input.Order !== 'loaded'}>
                                <ArrowDownWideNarrow strokeWidth={1.8} aria-hidden="true" />
                                <span>{Input.Order === 'loaded' ? '排序' : SortLabels[Input.Order]}</span>
                            </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end" sideOffset={8} className="traffic-sort-menu">
                            <DropdownMenuRadioGroup value={Input.Order}
                                onValueChange={Value => Input.OnChange('traffic_order', Value === 'loaded' ? '' : Value)}>
                                {Object.entries(SortLabels).map(([Value, Label]) => (
                                    <DropdownMenuRadioItem key={Value} value={Value}>{Label}</DropdownMenuRadioItem>
                                ))}
                            </DropdownMenuRadioGroup>
                        </DropdownMenuContent>
                    </DropMenu>
                </div>
                {Filters > 0 && (
                    <div className="traffic-active-filters" role="group" aria-label="已应用的连接筛选">
                        {Input.Account && (
                            <button type="button" onClick={() => Clear('account')}
                                aria-label={`清除账户筛选 ${Input.Account}`}>
                                <span>账户 · {Input.Account}</span><X aria-hidden="true" />
                            </button>
                        )}
                        {Input.Worker && (
                            <button type="button" onClick={() => Clear('worker')}
                                aria-label={`清除线程筛选 ${Input.Worker}`}>
                                <span>线程 · {Input.Worker}</span><X aria-hidden="true" />
                            </button>
                        )}
                        {ProtocolActive && (
                            <button type="button" onClick={() => Clear('protocol')} aria-label={`清除协议筛选 ${Input.Protocol}`}>
                                <span>{Input.Protocol}</span><X aria-hidden="true" />
                            </button>
                        )}
                        {StateActive && StateLabel && (
                            <button type="button" onClick={() => Clear('state')}
                                aria-label={`清除状态筛选 ${StateLabel}`}>
                                <span>{StateLabel}</span><X aria-hidden="true" />
                            </button>
                        )}
                    </div>
                )}
            </div>
        </div>
    );
}
