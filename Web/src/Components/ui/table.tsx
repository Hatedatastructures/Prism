import * as React from 'react';
import { cn } from 'cn';

function Table({
    className,
    ScrollLabel,
    ...props
}: React.ComponentProps<'table'> & { ScrollLabel?: string }) {
    const ScrollRef = React.useRef<HTMLDivElement>(null);
    const HintId = React.useId();
    const [ScopeLabel, SetScopeLabel] = React.useState('数据明细');
    const [ScrollState, SetScrollState] = React.useState({ Left: false, Right: false });
    const UpdateScroll = React.useCallback(() => {
        const Element = ScrollRef.current;
        if (!Element) return;
        const Next = {
            Left: Element.clientWidth > 0 && Element.scrollLeft > 1,
            Right:
                Element.clientWidth > 0 && Element.scrollWidth - Element.clientWidth - Element.scrollLeft > 1,
        };
        SetScrollState(Current =>
            Current.Left === Next.Left && Current.Right === Next.Right ? Current : Next,
        );
    }, []);
    React.useEffect(() => {
        const Element = ScrollRef.current;
        if (!Element) return;
        const Surface = Element.closest('section[aria-label], [data-slot="card"]');
        const Label = Surface?.getAttribute('aria-label') ?? Surface?.querySelector('h2, h3')?.textContent;
        if (Label) SetScopeLabel(`${Label}明细`);
        UpdateScroll();
        const Observer = new ResizeObserver(UpdateScroll);
        Observer.observe(Element);
        if (Element.firstElementChild) Observer.observe(Element.firstElementChild);
        return () => Observer.disconnect();
    }, [UpdateScroll, props.children]);
    const HasOverflow = ScrollState.Left || ScrollState.Right;
    const Label = ScrollLabel ?? props['aria-label'] ?? ScopeLabel;
    return (
        <div className="min-w-0">
            <div
                className="table-scroll-shell"
                data-can-scroll-left={ScrollState.Left}
                data-can-scroll-right={ScrollState.Right}>
                <div
                    ref={ScrollRef}
                    data-slot="table-container"
                    tabIndex={HasOverflow ? 0 : undefined}
                    role="region"
                    aria-label={Label}
                    aria-describedby={HasOverflow ? HintId : undefined}
                    onScroll={UpdateScroll}
                    className="relative w-full overflow-x-auto rounded-sm focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring">
                    <table
                        data-slot="table"
                        className={cn('w-full caption-bottom text-sm', className)}
                        {...props}
                        aria-label={props['aria-label'] ?? (props['aria-labelledby'] ? undefined : Label)}
                    />
                </div>
            </div>
            {HasOverflow && (
                <p id={HintId} className="mt-2 text-[13px] leading-5 text-balance text-muted-foreground">
                    左右滑动表格，或聚焦后使用方向键查看其余字段。
                </p>
            )}
        </div>
    );
}

function TableHeader({ className, ...props }: React.ComponentProps<'thead'>) {
    return <thead data-slot="table-header" className={cn('[&_tr]:border-b', className)} {...props} />;
}

function TableBody({ className, ...props }: React.ComponentProps<'tbody'>) {
    return (
        <tbody data-slot="table-body" className={cn('[&_tr:last-child]:border-0', className)} {...props} />
    );
}

function TableFooter({ className, ...props }: React.ComponentProps<'tfoot'>) {
    return (
        <tfoot
            data-slot="table-footer"
            className={cn('border-t bg-muted/50 font-medium [&>tr]:last:border-b-0', className)}
            {...props}
        />
    );
}

function TableRow({ className, ...props }: React.ComponentProps<'tr'>) {
    return (
        <tr
            data-slot="table-row"
            className={cn(
                'border-b transition-colors hover:bg-muted/50 has-aria-expanded:bg-muted/50 data-[state=selected]:bg-accent data-[state=selected]:[&>td:first-child]:shadow-[inset_3px_0_0_var(--primary)]',
                className,
            )}
            {...props}
        />
    );
}

function TableHead({ className, ...props }: React.ComponentProps<'th'>) {
    return (
        <th
            data-slot="table-head"
            className={cn(
                'h-[30px] px-3 text-left text-xs align-middle font-medium whitespace-nowrap text-muted-foreground [&:has([role=checkbox])]:pr-0',
                className,
            )}
            {...props}
        />
    );
}

function TableCell({ className, ...props }: React.ComponentProps<'td'>) {
    return (
        <td
            data-slot="table-cell"
            className={cn(
                'px-3 py-1 text-[15px] leading-[19px] align-middle whitespace-nowrap [&:has([role=checkbox])]:pr-0',
                className,
            )}
            {...props}
        />
    );
}

function TableCaption({ className, ...props }: React.ComponentProps<'caption'>) {
    return (
        <caption
            data-slot="table-caption"
            className={cn('mt-4 text-sm text-muted-foreground', className)}
            {...props}
        />
    );
}

export { Table, TableHeader, TableBody, TableFooter, TableHead, TableRow, TableCell, TableCaption };
