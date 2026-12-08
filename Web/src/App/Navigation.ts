import {
    ArrowLeftRight,
    ChartLine,
    ContactRound,
    Cpu,
    Layers2,
    LayoutGrid,
    ListChecks,
    Logs,
    Plug2,
    SlidersHorizontal,
    UsersRound,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';

/** @brief 管理导航的一条路径、文字和图标。 */
export type PrismNavItem = Readonly<{
    Path: string;
    Label: string;
    Description: string;
    Icon: LucideIcon;
}>;
/** @brief 带分组名称的管理导航项目。 */
export type PrismNavGroup = Readonly<{ Label: string; Items: readonly PrismNavItem[] }>;

/** @brief 按页面职责分组的管理导航。 */
export const Navigation: readonly PrismNavGroup[] = [
    {
        Label: '运行监测',
        Items: [
            { Path: '/', Label: '运行概览', Description: '流量与运行状态', Icon: LayoutGrid },
            { Path: '/sessions', Label: '连接', Description: 'Session 追踪、端点与传输阶段', Icon: ArrowLeftRight },
            { Path: '/events', Label: '事件', Description: '事件流、日志与关联资源', Icon: Logs },
            { Path: '/resources', Label: '资源', Description: '资源分析、内存采样与诊断', Icon: ChartLine },
        ],
    },
    {
        Label: '代理运行',
        Items: [
            { Path: '/ingresses', Label: '代理入口', Description: '监听、绑定与承载能力', Icon: Plug2 },
            { Path: '/protocols', Label: '协议', Description: '协议分析、类型与统计覆盖', Icon: Layers2 },
            { Path: '/workers', Label: '工作线程', Description: 'Worker 派发与接收状态', Icon: Cpu },
        ],
    },
    {
        Label: '访问控制',
        Items: [
            { Path: '/accounts', Label: '账户', Description: '代理账户、流量与额度', Icon: ContactRound },
            { Path: '/user-groups', Label: '用户组', Description: '成员与默认策略', Icon: UsersRound },
        ],
    },
    {
        Label: '系统管理',
        Items: [
            { Path: '/configuration', Label: '配置', Description: '配置草稿、差异与发布', Icon: SlidersHorizontal },
            { Path: '/operations', Label: '操作中心', Description: '请求的进度和结果', Icon: ListChecks },
        ],
    },
];
