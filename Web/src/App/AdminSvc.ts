import type { AdminDataSource } from '../Services/DataSource';

/** @brief 管理页面使用的演示或真实数据模式。 */
export type AdminMode = 'demo' | 'live';
/** @brief 提供给页面的管理数据端口和当前模式。 */
export type AdminServices = Readonly<{ Data: AdminDataSource; Mode: AdminMode }>;
