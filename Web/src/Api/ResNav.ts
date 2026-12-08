import type { To } from 'react-router';

/**
 * @brief 给内部目标补充时间与数据源参数，保留目标已指定的参数和 hash。
 * @param Target 字符串或对象形式的目标路径；绝对地址原样返回。
 * @param Current 当前页面的查询参数。
 * @return 合并后的目标路径或对象。
 */
export function ResourceDestination(Target: To, Current: URLSearchParams): To {
    if (typeof Target === 'string') {
        if (/^[a-z][a-z\d+.-]*:/i.test(Target) || Target.startsWith('//')) return Target;
        const HashIndex = Target.indexOf('#');
        const Hash = HashIndex < 0 ? '' : Target.slice(HashIndex);
        const Path = HashIndex < 0 ? Target : Target.slice(0, HashIndex);
        const QueryIndex = Path.indexOf('?');
        const Params = new URLSearchParams(QueryIndex < 0 ? '' : Path.slice(QueryIndex + 1));
        Merge(Params, Current);
        return `${QueryIndex < 0 ? Path : Path.slice(0, QueryIndex)}${Params.size ? `?${Params}` : ''}${Hash}`;
    }
    const Params = new URLSearchParams(Target.search);
    Merge(Params, Current);
    return { ...Target, search: Params.size ? `?${Params}` : '' };
}
/**
 * @brief 在目标缺少时间或数据源参数时，从当前查询补充。
 * @param Target 按引用更新的目标查询参数。
 * @param Current 当前页面的查询参数。
 */
function Merge(Target: URLSearchParams, Current: URLSearchParams): void {
    const HasTime = ['range', 'from', 'to'].some(Key => Target.has(Key));
    if (!HasTime)
        for (const Key of ['range', 'from', 'to']) {
            const Value = Current.get(Key);
            if (Value !== null) Target.set(Key, Value);
        }
    if (!Target.has('source') && Current.has('source')) Target.set('source', Current.get('source') ?? '');
}
