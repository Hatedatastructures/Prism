import assert from 'node:assert/strict';
import test from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter, Outlet, Route, Routes } from 'react-router';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useAdminQuery } from '../src/Features/UseOps.ts';

const DefaultFreshMs = 2_000;
const FreshTimes = [undefined, 0, 1, DefaultFreshMs, 5_000];
const Ages = [0, 1, 1_999, 2_000, 2_001, 4_999, 5_000, 5_001];

function SessionTarget(Options: Readonly<{ StaleTime?: number }>) {
    const Query = useAdminQuery<string>('session-target', () => assert.fail('只应读取预置缓存'), Options);
    assert.equal(Query.data, 'cached');
    return Query.isStale ? 'stale' : 'fresh';
}

for (const FreshMs of FreshTimes) {
    for (const Age of Ages) {
        test(`会话目标缓存 StaleTime=${FreshMs ?? 'default'} age=${Age}ms`, T => {
            const Now = Date.UTC(2026, 0, 1);
            T.mock.method(Date, 'now', () => Now);
            const Client = new QueryClient();
            T.after(() => Client.clear());
            Client.setQueryData(['operations', 'session-target'], 'cached', { updatedAt: Now - Age });

            const Options = FreshMs === undefined ? {} : { StaleTime: FreshMs };
            const Target = createElement(Route, { index: true, element: createElement(SessionTarget, Options) });
            const Layout = createElement(Outlet, { context: { Mode: 'live' } });
            const RoutesTree = createElement(Routes, null, createElement(Route, { element: Layout }, Target));
            const App = createElement(QueryClientProvider, { client: Client }, createElement(MemoryRouter, null, RoutesTree));
            assert.equal(renderToStaticMarkup(App), Age >= (FreshMs ?? DefaultFreshMs) ? 'stale' : 'fresh');
        });
    }
}
