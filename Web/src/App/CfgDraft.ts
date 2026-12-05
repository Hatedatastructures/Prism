import { useEffect, useSyncExternalStore } from 'react';
import type { ConfigurationSnapshot } from '../Services/DataSource.ts';

/** @brief 配置草稿所属的数据模式和实例身份。 */
export type ConfigurationDraftSource = Readonly<{
    Mode: 'live' | 'demo';
    Identity: Readonly<{ InstanceKey: string; ProcessId: string; Incarnation: string }> | null;
}>;
/** @brief 跨路由保留在内存中的配置草稿及其基线。 */
export type ConfigurationDraft = Readonly<{
    Text: string;
    Baseline: ConfigurationSnapshot;
    Source: ConfigurationDraftSource;
    UpdatedAt: string;
}>;
/** @brief 写入配置草稿时由调用方提供的内容。 */
type ConfigurationDraftInput = Pick<ConfigurationDraft, 'Text' | 'Baseline' | 'Source'>;

/** @brief 当前内存草稿；尚未创建或已清除时为空。 */
let CurrentDraft: ConfigurationDraft | null = null;
/** @brief 草稿变化时需要通知的订阅者。 */
const Listeners = new Set<() => void>();

/**
 * @brief 注册草稿变化订阅者。
 * @param Listener 草稿变化时调用的函数。
 * @return 移除该订阅者的函数。
 */
function Subscribe(Listener: () => void): () => void {
    Listeners.add(Listener);
    return () => Listeners.delete(Listener);
}

/**
 * @brief 读取当前内存草稿。
 * @return 当前草稿；没有草稿时返回 null。
 */
export function GetConfigurationDraft(): ConfigurationDraft | null {
    return CurrentDraft;
}

/**
 * @brief 检查当前是否有内存草稿。
 * @return 有草稿时返回 true，否则返回 false。
 */
function HasDraft(): boolean {
    return CurrentDraft !== null;
}

/**
 * @brief 订阅配置草稿变化。
 * @return 当前草稿；没有草稿时返回 null。
 */
export function useConfigurationDraft(): ConfigurationDraft | null {
    return useSyncExternalStore(Subscribe, GetConfigurationDraft, () => null);
}

/**
 * @brief 写入同一来源的配置草稿，并在内容变化时通知订阅者。
 * @param Input 草稿文本、基线和来源。
 * @return 写入或内容未变化时返回 true；已有草稿的来源不匹配时返回 false。
 */
export function SetConfigurationDraft(Input: ConfigurationDraftInput): boolean {
    if (CurrentDraft && !IsConfigurationDraftFor(CurrentDraft, Input.Source)) return false;
    if (
        CurrentDraft &&
        CurrentDraft.Text === Input.Text &&
        CurrentDraft.Baseline.Generation === Input.Baseline.Generation &&
        CurrentDraft.Baseline.Text === Input.Baseline.Text
    )
        return true;
    CurrentDraft = { ...Input, UpdatedAt: new Date().toISOString() };
    for (const Listener of Listeners) Listener();
    return true;
}

/**
 * @brief 检查草稿是否属于指定模式和完整实例身份。
 * @param Draft 待检查的草稿。
 * @param Source 当前数据来源。
 * @return 模式及非空身份字段全部匹配时返回 true，否则返回 false。
 */
export function IsConfigurationDraftFor(
    Draft: ConfigurationDraft,
    Source: ConfigurationDraftSource,
): boolean {
    const Original = Draft.Source.Identity,
        Current = Source.Identity;
    return (
        Draft.Source.Mode === Source.Mode &&
        Original !== null &&
        Current !== null &&
        Original.InstanceKey.length > 0 &&
        Original.ProcessId.length > 0 &&
        Original.Incarnation.length > 0 &&
        Current.InstanceKey.length > 0 &&
        Current.ProcessId.length > 0 &&
        Current.Incarnation.length > 0 &&
        Original.InstanceKey === Current.InstanceKey &&
        Original.ProcessId === Current.ProcessId &&
        Original.Incarnation === Current.Incarnation
    );
}

/** @brief 清除内存草稿并通知订阅者；没有草稿时不通知。 */
export function ClearConfigurationDraft(): void {
    if (CurrentDraft === null) return;
    CurrentDraft = null;
    for (const Listener of Listeners) Listener();
}

/**
 * @brief 存在内存草稿时在页面卸载前提醒用户。
 * @return 不渲染页面内容。
 */
export function ConfigurationDraftUnloadGuard(): null {
    const Dirty = useSyncExternalStore(Subscribe, HasDraft, () => false);
    useEffect(() => {
        if (!Dirty) return;
        const WarnBeforeUnload = (Event: BeforeUnloadEvent): void => {
            Event.preventDefault();
            Event.returnValue = '';
        };
        window.addEventListener('beforeunload', WarnBeforeUnload);
        return () => window.removeEventListener('beforeunload', WarnBeforeUnload);
    }, [Dirty]);
    return null;
}
