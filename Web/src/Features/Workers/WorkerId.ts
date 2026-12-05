/** @brief 可用于确认工作线程槽位的完整身份。 */
export type WorkerIdentity = Readonly<{
    /** @brief 工作线程标识。 */
    Id: string;
    /** @brief 所属进程标识。 */
    ProcessId: string;
    /** @brief 所属配置代次标识。 */
    GenerationId: string;
}>;

/** @brief 从导航目标取得的工作线程身份，进程和代次可能缺失。 */
export type ExpectedWorkerIdentity = Readonly<{
    /** @brief 目标工作线程标识。 */
    Id: string;
    /** @brief 目标进程标识；缺失时为空。 */
    ProcessId: string | null;
    /** @brief 目标代次标识；缺失时为空。 */
    GenerationId: string | null;
}>;

/** @brief 工作线程身份核验的结果。 */
export type WorkerIdentityStatus = 'verified' | 'scope-missing' | 'changed' | 'unavailable';

/** @brief 可以携带工作线程身份的目标页面。 */
export type WorkerDestination = 'workers' | 'sessions' | 'events';

/**
 * @brief 核对导航目标与当前工作线程槽位身份。
 * @param Expected 导航中提供的预期身份。
 * @param Current 当前槽位身份；不可用时为空。
 * @return 返回身份一致、范围缺失、身份变化或当前记录不可用的状态。
 */
export function CheckWorkerIdentity(
    Expected: ExpectedWorkerIdentity,
    Current: WorkerIdentity | null,
): WorkerIdentityStatus {
    if (!Expected.ProcessId || !Expected.GenerationId) return 'scope-missing';
    if (Current === null) return 'unavailable';
    return Expected.Id === Current.Id &&
        Expected.ProcessId === Current.ProcessId &&
        Expected.GenerationId === Current.GenerationId
        ? 'verified'
        : 'changed';
}

/**
 * @brief 为目标链接附加工作线程、进程和代次身份。
 * @param Destination 目标页面。
 * @param Worker 需要保留的完整工作线程身份。
 * @return 带身份查询参数的路径。
 */
export function WorkerTargetPath(Destination: WorkerDestination, Worker: WorkerIdentity): string {
    const Scope = new URLSearchParams({
        worker: Worker.Id,
        process: Worker.ProcessId,
        generation: Worker.GenerationId,
    });
    return `/${Destination}?${Scope}`;
}
