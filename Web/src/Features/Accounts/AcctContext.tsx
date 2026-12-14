/** @file 同屏核对账户用量在当前目录中的占比与常用限制。 */
import { ArrowRight } from 'lucide-react';
import type { AccountRecord, GroupRecord } from '../../Services/DataSource';
import { FormatBytes, FormatCount, FormatRate, MeasureValue } from '../../Components/Ui';
import { Proportion } from '../Overview/Activity';
import { TimeLink } from '../TimeLink';
import { AccountLimits, AccountPortion } from './AcctFacts';

export function AccountContext({ Account, Group, Rows, OpenPolicy }: Readonly<{
    Group: GroupRecord | undefined;
    Account: AccountRecord;
    Rows: readonly AccountRecord[];
    OpenPolicy: () => void;
}>) {
    const Portion = AccountPortion(Rows, Account);
    const Limits = Account.Revoked ? [] : AccountLimits(Account.EffectivePolicy);
    if (!Portion && !Limits.length && !Group) return null;
    return (
        <div className="account-context">
            {Portion && <section aria-label="账户占比" className="account-distribution">
                <header className="account-activity-heading">
                    <h3 className="account-section-title">账户占比</h3>
                    <span>已载入同代账户 {FormatCount(Portion.Count)} 个</span>
                </header>
                <dl>
                    <PortionRow Label="根连接" Amount={BigInt(Account.ActiveSessions)} Total={Portion.Roots} />
                    {Portion.Totals && Account.Traffic && <>
                        <PortionRow Label="上行流量" Amount={BigInt(Account.Traffic.Up)} Total={Portion.Totals.Up} Direction="up" />
                        <PortionRow Label="下行流量" Amount={BigInt(Account.Traffic.Down)} Total={Portion.Totals.Down} Direction="down" />
                    </>}
                </dl>
                {!Portion.Totals && <p className="account-reading-note">部分账户缺少流量统计，仅比较根连接。</p>}
            </section>}
            {(!Portion || !Limits.length) && Group && <section className="account-limits" aria-label="所在组概况">
                <header className="account-activity-heading">
                    <h3 className="account-section-title">所在组概况</h3>
                    <TimeLink className="account-context-action" to={`/user-groups?group=${encodeURIComponent(Group.Id)}`}>
                        {Group.Name} <ArrowRight size={14} aria-hidden="true" />
                    </TimeLink>
                </header>
                <dl>
                    <div><dt>配置账户</dt><dd>{FormatCount(Group.ConfiguredAccountCount)}</dd></div>
                    <div><dt>活跃账户</dt><dd>{FormatCount(Group.ActiveAccountCount)}</dd></div>
                    {Group.ActiveSessions !== null && <div><dt>组内根连接</dt><dd>{FormatCount(Group.ActiveSessions)}</dd></div>}
                    {Group.Traffic && <div><dt>组内累计流量</dt>
                        <dd><MeasureValue Value={FormatBytes(String(BigInt(Group.Traffic.Up) + BigInt(Group.Traffic.Down)))} /></dd></div>}
                </dl>
            </section>}
            {Limits.length > 0 && <section aria-label="生效限制" className="account-limits">
                <header className="account-activity-heading">
                    <h3 className="account-section-title">生效限制</h3>
                    <button type="button" className="account-context-action" onClick={OpenPolicy}>
                        核对来源 <ArrowRight size={14} aria-hidden="true" />
                    </button>
                </header>
                <dl>
                    {Limits.map(({ Field, Value, Kind, Label }) =>
                        <div key={Field}>
                            <dt>{Label}</dt>
                            <dd><MeasureValue Value={Value === null ? '未限制' :
                                Kind === 'rate' ? FormatRate(Value) : FormatCount(Value)} /></dd>
                        </div>)}
                </dl>
            </section>}
        </div>
    );
}

function PortionRow({ Label, Amount, Total, Direction }: Readonly<{
    Label: string;
    Amount: bigint;
    Total: bigint;
    Direction?: 'up' | 'down';
}>) {
    const Format = (Value: bigint) => Direction ? FormatBytes(String(Value)) : FormatCount(String(Value));
    const Defined = Total > 0n && Amount <= Total;
    return (
        <div data-direction={Direction}>
            <dt>{Label}</dt>
            <dd>
                <span>{Format(Amount)} / {Format(Total)}</span>
                <span className="account-scale" aria-hidden="true">
                    {Defined && <i style={{ width: `${Number(Amount) / Number(Total) * 100}%` }} />}
                </span>
                <b>{Defined ? Proportion(Amount, Total) : '—'}</b>
            </dd>
        </div>
    );
}
