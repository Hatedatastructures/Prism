import type { ReactNode } from 'react';
import { useId } from 'react';
import { ArrowRight, CircleAlert, TriangleAlert } from 'lucide-react';
import { NavLink } from 'react-router';
import { FormatTime } from '../../Components/Ui';
import type { EventPage } from '../../Services/DataSource';
import { WithTime } from '../TimeRange';
import type { OverviewQueryState } from './HomeLogic';

/** @brief 预览当前进程已载入的警告和错误，按事件序号倒序显示至多三条。 */
export function AlertPeek(
    Input: Readonly<{
        Events: EventPage | undefined;
        State: OverviewQueryState;
        ProcessId: string;
        Params: URLSearchParams;
    }>,
): ReactNode {
    const Heading = useId();
    const Alerts =
        Input.State === 'success'
            ? (Input.Events?.Items ?? [])
                  .filter(
                      Event =>
                          Event.ProcessId === Input.ProcessId &&
                          (Event.Severity === 'warning' || Event.Severity === 'error'),
                  )
                  .sort((Left, Right) => Number(BigInt(Right.Sequence) - BigInt(Left.Sequence)))
                  .slice(0, 3)
            : [];

    return (
        <section className="overview-alerts" aria-labelledby={Heading}>
            <header className="overview-heading">
                <h2 id={Heading}>近期告警</h2>
                <NavLink className="overview-link" to={WithTime('/events', Input.Params)}>
                    查看事件
                    <ArrowRight aria-hidden="true" />
                </NavLink>
            </header>
            <div className="overview-alert-body">
                {Alerts.length > 0 ? (
                    <ul aria-label="当前进程的告警预览">
                        {Alerts.map(Event => {
                            const IsError = Event.Severity === 'error';
                            const Icon = IsError ? CircleAlert : TriangleAlert;
                            const Message = Event.Message || Event.Kind;
                            const Target = new URLSearchParams({
                                event: Event.Id,
                                sequence: String(Event.Sequence),
                                process: Event.ProcessId,
                                generation: Event.GenerationId,
                            });
                            return (
                                <li key={Event.Id}>
                                    <NavLink className="overview-alert-row" to={WithTime(`/events?${Target}`, Input.Params)}>
                                        <span className="overview-alert-icon" data-error={IsError}>
                                            <Icon aria-hidden="true" />
                                        </span>
                                        <div className="min-w-0">
                                            <p className="truncate" title={Message}>{Message}</p>
                                            <p className="overview-alert-meta">
                                                {IsError ? '错误' : '警告'} · #{Event.Sequence}
                                                {Event.WorkerId && ` · ${Event.WorkerId}`}
                                            </p>
                                        </div>
                                        <time className="overview-alert-time" dateTime={Event.Time}>
                                            {FormatTime(Event.Time)}
                                        </time>
                                    </NavLink>
                                </li>
                            );
                        })}
                    </ul>
                ) : (
                    <p role="status" className="py-3 text-xs leading-5 text-muted-foreground">
                        {Input.State === 'pending'
                            ? '正在读取事件…'
                            : Input.State === 'error'
                              ? '事件读取失败'
                              : '已载入的当前进程事件中没有告警'}
                    </p>
                )}
            </div>
        </section>
    );
}
