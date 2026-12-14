/** @file 端口按监听 ID 查询同一时段，和协议共用限流与缺测逻辑。 */
import { useMemo, useState } from 'react';
import type { BootstrapSnapshot, IngressRecord } from '../../Services/DataSource';
import { useWindowBatch } from '../WindowBatch';
import type { HistoryComparison } from '../HistPanel';

export function usePortHistory(Rows: readonly IngressRecord[], Enabled: boolean, Instance: BootstrapSnapshot | undefined) {
    const Targets = useMemo(() => Rows.map(Row => ({ Scope: 'ingress' as const, Key: Row.Id })), [Rows]);
    const Batch = useWindowBatch(Targets, Enabled, Instance);
    const [Selection, SetSelection] = useState<{ Key: string; Time: number; Pinned: boolean } | null>(null);
    const [Line, SetLine] = useState<string | null>(null);
    const Comparison: HistoryComparison = {
        Domain: Batch.Domain,
        Scale: Batch.Scale,
        Cursor: Selection?.Key === Batch.RangeKey && Selection.Time >= Batch.Domain[0] && Selection.Time <= Batch.Domain[1]
            ? Selection : null,
        OnChange: Point => SetSelection(Point ? { Key: Batch.RangeKey, ...Point } : null),
        Line,
        OnSelect: SetLine,
    };
    return { ...Batch, Comparison };
}

export type PortHistory = ReturnType<typeof usePortHistory>;
