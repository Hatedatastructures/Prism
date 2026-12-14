/** @file 仅在用户主动排序时平移仍然可见的记录。轮询、搜索和切换范围直接更新。 */
import { useLayoutEffect, useRef } from 'react';
import type { RefObject } from 'react';

export function useSortMotion(Directory: RefObject<HTMLElement | null>) {
    const Before = useRef<Map<HTMLElement, DOMRect> | null>(null);
    useLayoutEffect(() => {
        const Positions = Before.current;
        Before.current = null;
        if (!Positions || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
        const Moves = [];
        for (const [Item, From] of Positions) {
            if (!Item.isConnected) continue;
            const To = Item.getBoundingClientRect();
            if (!To.width || To.bottom < 0 || To.top > window.innerHeight) continue;
            const X = From.left - To.left;
            const Y = From.top - To.top;
            if (X || Y) Moves.push({ Item, X, Y });
        }
        for (const { Item, X, Y } of Moves) {
            Item.animate([{ transform: `translate(${X}px, ${Y}px)` }, { transform: 'none' }],
                { duration: 220, easing: 'cubic-bezier(.2,.75,.24,1)' });
        }
    });
    return () => {
        if (!Directory.current || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
        const Positions = new Map<HTMLElement, DOMRect>();
        for (const Item of Directory.current.querySelectorAll<HTMLElement>('[data-sort-item]')) {
            const Box = Item.getBoundingClientRect();
            if (Box.width && Box.bottom >= 0 && Box.top <= window.innerHeight) Positions.set(Item, Box);
        }
        Before.current = Positions;
    };
}
