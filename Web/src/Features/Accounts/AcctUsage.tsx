import { useState } from 'react';
import type { ReactNode } from 'react';
import { Alert, AlertDescription, AlertTitle } from '@/Components/ui/alert';
import { Button } from '@/Components/ui/button';
import { Input as TextInput } from '@/Components/ui/input';
import { FormatBytes, FormatTime, QueryState, ProgressBar } from '../../Components/Ui';
import { ConfirmAct } from '../../Components/ConfirmAct';
import { Fraction } from '../../Api/Analysis';
import type { AccountRecord, AccountUsage, UsageAdjustment } from '../../Services/DataSource';
import { useAdminMutation, useAdminQuery, useAdminServices, useBootstrapIdentity } from '../UseOps';
import { ActionNote } from '../ActionNote';

/**
 * @brief 显示账户周期额度，并在具备能力和账本身份时提供调整入口。
 * @param Input 目标账户及可选的打开完整账本回调。
 * @return 账户额度预览或账本区域。
 */
export function AcctUsage(
    Input: Readonly<{ Account: AccountRecord; OnOpenLedger?: () => void }>,
): ReactNode {
    const { Mode } = useAdminServices();
    const Bootstrap = useBootstrapIdentity();
    const AccountKey = Input.Account.AccountKey;
    const Preview = Input.OnOpenLedger !== undefined;
    const Identity = Bootstrap.error ? undefined : Bootstrap.data;
    const CanReadUsage = Identity?.Capabilities.includes('accounts.usage.read') === true;
    const CanAdjustUsage = Identity?.Capabilities.includes('accounts.usage.adjust') === true;
    const Query = useAdminQuery(
        'account-usage',
        async Source => {
            if (!AccountKey) throw new Error('当前账户快照尚未提供账本关联标识');
            if (!Source.GetAccountUsage) throw new Error('当前数据源尚未提供可靠额度账本');
            const Usage = await Source.GetAccountUsage(AccountKey);
            if (Usage.AccountKey !== AccountKey) throw new Error('额度账本返回的身份与所选账户不匹配');
            return Usage;
        },
        {
            Scope: [Mode, Identity?.ProcessId, Identity?.Incarnation, AccountKey],
            Enabled: CanReadUsage && !!AccountKey,
        },
    );
    const Adjust = useAdminMutation((Source, Value: UsageAdjustment) => {
        if (!Source.AdjustUsage) throw new Error('当前实例尚未提供额度调整能力');
        return Source.AdjustUsage(Value);
    });
    const [Kind, SetKind] = useState<'add_allowance' | 'release_uncertain'>('add_allowance');
    const [Bytes, SetBytes] = useState(''),
        [Reason, SetReason] = useState('');
    const Usage = Query.data;
    const Valid =
        /^(0|[1-9]\d*)$/.test(Bytes) &&
        BigInt(Bytes || '0') > 0n &&
        BigInt(Bytes || '0') <= 18446744073709551615n &&
        Reason.trim().length >= 2;
    const SubmitAdjustment = async () => {
        if (
            !CanReadUsage ||
            !CanAdjustUsage ||
            !Usage?.Available ||
            !AccountKey ||
            Usage.AccountKey !== AccountKey
        )
            throw new Error('缺少可调整的账本身份或权限，无法提交调整');
        const Result = await Adjust.mutateAsync({
            AccountKey: Usage.AccountKey,
            Revision: Usage.Revision,
            Kind,
            Bytes,
            Reason: Reason.trim(),
        });
        if (Result.Status !== 'accepted' && Result.Status !== 'running') {
            const CurrentIdentity = await Bootstrap.refetch();
            if (
                !CurrentIdentity.error &&
                CurrentIdentity.data?.ProcessId === Identity?.ProcessId &&
                CurrentIdentity.data?.Incarnation === Identity?.Incarnation &&
                CurrentIdentity.data?.Capabilities.includes('accounts.usage.read')
            )
                await Query.refetch();
        }
        return Result;
    };
    return (
        <section
            className={`usage-section ${Preview ? 'account-quota-preview' : 'account-quota-ledger'}`}
            aria-label="账户周期额度">
            <header className="account-quota-heading">
                <h3 className="account-section-title">本周期额度</h3>
                {Input.OnOpenLedger && (
                    <Button
                        type="button"
                        variant="link"
                        size="sm"
                        className="account-context-action"
                        onClick={Input.OnOpenLedger}>
                        查看额度账本
                    </Button>
                )}
            </header>
            {Bootstrap.isPending && !Bootstrap.data && (
                <p role="status" className="text-sm text-muted-foreground">
                    正在核对账户额度读取能力…
                </p>
            )}
            {Bootstrap.error && (
                <Alert variant="destructive">
                    <AlertTitle>无法核对额度能力</AlertTitle>
                    <AlertDescription>{Bootstrap.error.message}。未请求账户额度或开放调整。</AlertDescription>
                </Alert>
            )}
            {Bootstrap.data && !Bootstrap.error && !CanReadUsage && (
                <Alert role="note">
                    <AlertTitle>额度读取不可用</AlertTitle>
                    <AlertDescription>
                        当前实例未提供账户额度读取能力（accounts.usage.read）；未请求额度账本。
                    </AlertDescription>
                </Alert>
            )}
            {Bootstrap.data && CanReadUsage && !AccountKey && (
                <Alert role="note">
                    <AlertTitle>缺少账本身份</AlertTitle>
                    <AlertDescription>
                        当前账户快照未提供额度账本关联标识；未使用显示名称代替身份发起查询。
                    </AlertDescription>
                </Alert>
            )}
            {CanReadUsage && !!AccountKey && Preview && Query.isPending && (
                <p role="status" className="account-reading-note">
                    正在载入账户额度账本…
                </p>
            )}
            {CanReadUsage && !!AccountKey && (!Preview || !Query.isPending) && (
                <QueryState
                    Pending={Query.isPending}
                    Error={Query.error}
                    HasData={Usage !== undefined}
                    Label="账户额度账本"
                    Children={
                        Usage?.Available ? (
                            <UsageBalance Usage={Usage} />
                        ) : Usage ? (
                            <Alert role="note">
                                <AlertTitle>账本不可用</AlertTitle>
                                <AlertDescription>
                                    {Usage.Failure ?? '有限额度账户不能获取新传输信用'}
                                </AlertDescription>
                            </Alert>
                        ) : null
                    }
                />
            )}
            {!Preview && CanReadUsage && !!AccountKey && Usage?.Available && (
                <>
                    <dl className="account-ledger-facts">
                        <UsageFact
                            Label="已结算"
                            Value={FormatBytes(Usage.SettledBytes)}
                        />
                        <UsageFact
                            Label="在途预约"
                            Value={FormatBytes(Usage.ReservedBytes)}
                        />
                        <UsageFact
                            Label="异常未结清占额"
                            Value={FormatBytes(Usage.UncertainBytes)}
                        />
                        <UsageFact Label="超额" Value={FormatBytes(Usage.OverageBytes)} />
                        <UsageFact
                            Label="周期开始"
                            Value={FormatTime(Usage.CycleStart, true)}
                        />
                        <UsageFact
                            Label="下次重置"
                            Value={
                                Usage.CycleEnd
                                    ? FormatTime(Usage.CycleEnd, true)
                                    : '不重置'
                            }
                        />
                    </dl>
                    {CanAdjustUsage ? (
                        <details className="usage-adjustment rounded-lg border">
                            <summary className="cursor-pointer px-4 py-3 text-sm font-medium">
                                调整本周期额度
                            </summary>
                            <div className="space-y-4 border-t p-4">
                                <fieldset
                                    role="radiogroup"
                                    aria-label="调整类型"
                                    className="space-y-2">
                                    <legend className="text-sm font-medium">
                                        调整类型
                                    </legend>
                                    <div className="grid gap-2 sm:grid-cols-2">
                                        {(
                                            [
                                                {
                                                    Value: 'add_allowance',
                                                    Label: '增加本周期额度',
                                                },
                                                {
                                                    Value: 'release_uncertain',
                                                    Label: '释放异常占额',
                                                },
                                            ] as const
                                        ).map(Option => (
                                            <label
                                                key={Option.Value}
                                                className="flex cursor-pointer items-center gap-2 rounded-lg border p-3 text-sm has-checked:bg-muted">
                                                <input
                                                    type="radio"
                                                    name="usage-kind"
                                                    value={Option.Value}
                                                    checked={Kind === Option.Value}
                                                    onChange={() => SetKind(Option.Value)}
                                                    disabled={Adjust.isPending}
                                                    className="accent-primary"
                                                />
                                                <span>
                                                    <span className="block">
                                                        {Option.Label}
                                                    </span>
                                                    <span className="block text-xs text-muted-foreground">
                                                        {Option.Value === 'add_allowance'
                                                            ? '提高当前周期可用上限'
                                                            : '核对后释放未结清占额'}
                                                    </span>
                                                </span>
                                            </label>
                                        ))}
                                    </div>
                                </fieldset>
                                <div className="space-y-2">
                                    <label
                                        className="text-sm font-medium"
                                        htmlFor="usage-bytes">
                                        字节量
                                    </label>
                                    <TextInput
                                        id="usage-bytes"
                                        value={Bytes}
                                        onChange={Event => SetBytes(Event.target.value)}
                                        inputMode="numeric"
                                        placeholder="例如 1073741824"
                                        disabled={Adjust.isPending}
                                    />
                                </div>
                                <div className="space-y-2">
                                    <label
                                        className="text-sm font-medium"
                                        htmlFor="usage-reason">
                                        调整原因
                                    </label>
                                    <TextInput
                                        id="usage-reason"
                                        value={Reason}
                                        onChange={Event => SetReason(Event.target.value)}
                                        maxLength={256}
                                        disabled={Adjust.isPending}
                                    />
                                </div>
                                <ConfirmAct
                                    Label="提交调整"
                                    Title="确认调整账户账本？"
                                    Description={`${Input.Account.Label} · ${Kind === 'add_allowance' ? '增加额度' : '释放异常占额'} ${Valid ? FormatBytes(Bytes) : ''}。使用账本修订 ${Usage.Revision}，冲突时重新读取，不覆盖并发变化。`}
                                    ConfirmLabel="确认调整"
                                    Disabled={!Valid}
                                    Busy={Adjust.isPending}
                                    OnConfirm={SubmitAdjustment}
                                />
                            </div>
                        </details>
                    ) : (
                        <p className="text-sm text-muted-foreground">
                            当前实例未提供额度调整能力（accounts.usage.adjust）；账本保持只读。
                        </p>
                    )}
                </>
            )}
            {!Preview && Adjust.data && <ActionNote Result={Adjust.data} />}
        </section>
    );
}

/**
 * @brief 展示账户额度、可用余额和可计算的占用比例。
 * @param Usage 当前账户的额度账本快照。
 * @return 额度余额组件；无法计算比例时展示原因。
 */
function UsageBalance({ Usage }: Readonly<{ Usage: AccountUsage }>): ReactNode {
    const Limit = Usage.LimitBytes === null ? null : BigInt(Usage.LimitBytes);
    const Remaining = Usage.RemainingBytes === null ? null : BigInt(Usage.RemainingBytes);
    const Occupied = Limit !== null && Remaining !== null && Remaining <= Limit ? Limit - Remaining : null;
    const Percent = Occupied === null ? null : Fraction(Occupied.toString(), Usage.LimitBytes);
    const PercentLabel =
        Percent === null ? '' : Percent === 0 ? (Occupied === 0n ? '0%' : '<0.01%') : `${Percent.toFixed(2)}%`;
    return (
        <div className="account-quota-balance">
            <div className="account-quota-values">
                <div>
                    <p>可用余额</p>
                    <p>{Limit === null ? '不限额' : FormatBytes(Usage.RemainingBytes)}</p>
                </div>
                <div>
                    <p>本周期总额</p>
                    <p>{Limit === null ? '不限额' : FormatBytes(Usage.LimitBytes)}</p>
                </div>
            </div>
            {Percent !== null && (
                <div className="account-quota-meter">
                    <div>
                        <span>额度已占用</span>
                        <span>{PercentLabel}</span>
                    </div>
                    <ProgressBar Value={Percent} Label="额度已占用比例" />
                    <p className="account-reading-note">已结算、在途预约及异常未结清占额</p>
                </div>
            )}
            {Percent === null && Limit !== null && (
                <p className="account-reading-note">
                    {Limit === 0n
                        ? '周期额度为 0，不计算占用比例。'
                        : Remaining === null
                          ? '余额未提供，无法计算占用比例。'
                          : '余额高于周期额度，无法计算占用比例。'}
                </p>
            )}
        </div>
    );
}

/**
 * @brief 展示一项账户账本字段。
 * @param Input 字段标签和展示值。
 * @return 描述列表中的单项内容。
 */
function UsageFact(Input: Readonly<{ Label: string; Value: string }>): ReactNode {
    return (
        <div className="min-w-0 border-b py-3">
            <dt className="text-xs text-muted-foreground">{Input.Label}</dt>
            <dd className="mt-1 break-words font-medium tabular-nums">{Input.Value}</dd>
        </div>
    );
}
