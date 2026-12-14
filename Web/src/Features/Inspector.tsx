/** @file 协议和线程共享的诊断抽屉。关闭后归还列表焦点，切换对象不改变列表尺寸。 */
import { useRef } from 'react';
import type { ReactNode, RefObject } from 'react';
import { ChevronLeft, ChevronRight, X } from 'lucide-react';
import { Sheet, SheetContent, SheetDescription, SheetTitle } from '@/Components/ui/sheet';

export function Inspector({ Title, Label, Directory, Description, Id, ReturnLabel, OnClose, OnPrev, OnNext, children }: Readonly<{
    Title: string;
    Label: string;
    Directory: RefObject<HTMLElement | null>;
    Description: string;
    Id: string;
    ReturnLabel: string;
    OnClose: () => void;
    OnPrev?: (() => void) | undefined;
    OnNext?: (() => void) | undefined;
    children: ReactNode;
}>): ReactNode {
    const Close = useRef<HTMLButtonElement>(null);
    return (
        <Sheet open onOpenChange={Open => { if (!Open) OnClose(); }}>
            <SheetContent className="resource-drawer prism-workspace" showCloseButton={false}
                onEscapeKeyDown={Event => {
                    // 第一次 Escape 留给正在读数的图表，清除读数后才能关闭抽屉。
                    const Chart = Event.target instanceof Element ? Event.target.closest('.time-series-chart') : null;
                    if (Chart?.querySelector('.time-series-chart__crosshair')) Event.preventDefault();
                }}
                onOpenAutoFocus={Event => {
                    Event.preventDefault();
                    Close.current?.focus({ preventScroll: true });
                }}
                onCloseAutoFocus={Event => {
                    Event.preventDefault();
                    const Root = Directory.current;
                    if (!Root) return;
                    const Button = [...Root.querySelectorAll<HTMLElement>('[data-record-id]')]
                        .find(Node => Node.dataset.recordId === Id && Node.getClientRects().length > 0);
                    const Target = Button ?? Root;
                    Target.focus({ preventScroll: true });
                    if (Button) Button.scrollIntoView({ block: 'nearest' });
                }}>
                <header className="resource-drawer-nav">
                    <SheetTitle>{Title}</SheetTitle>
                    <SheetDescription className="sr-only">{Description}</SheetDescription>
                    <div>
                        <button type="button" onClick={OnPrev} aria-disabled={!OnPrev} aria-label="上一项" title="上一项">
                            <ChevronLeft size={17} aria-hidden="true" />
                        </button>
                        <button type="button" onClick={OnNext} aria-disabled={!OnNext} aria-label="下一项" title="下一项">
                            <ChevronRight size={17} aria-hidden="true" />
                        </button>
                        <button type="button" ref={Close} onClick={OnClose} title="关闭并返回清单" aria-description="关闭诊断并返回清单" aria-label={ReturnLabel}>
                            <X size={19} aria-hidden="true" />
                        </button>
                    </div>
                </header>
                <section key={Id} className="resource-drawer-body" aria-label={Label}>{children}</section>
            </SheetContent>
        </Sheet>
    );
}
