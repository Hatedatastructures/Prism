/** @file 端口与协议共用窗口历史能力判断。 */
import { useAdminServices, useBootstrapIdentity } from './UseOps';
/** 管理端未开放历史时直接展示快照，避免提供无响应的趋势选择。 */
export function useServiceHistory() {
    const Bootstrap = useBootstrapIdentity();
    const Services = useAdminServices();
    const Notice = Services.Mode === 'demo' ? null
        : Bootstrap.error ? '无法确认窗口历史能力，已暂停查询。'
        : Bootstrap.isPending ? '正在确认历史范围…'
        : Bootstrap.data.Capabilities.includes('history.read') ? null : '当前实例未开放窗口历史，仅显示快照。';
    return { Bootstrap, Notice };
}
