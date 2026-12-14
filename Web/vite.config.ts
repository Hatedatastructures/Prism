import { defineConfig } from 'vite';
import Path from 'node:path';
import Tailwind from '@tailwindcss/vite';
import React from '@vitejs/plugin-react';
import { TrustedProxyOrigin } from './scripts/ProxyTrust.ts';

/** @brief 手动构建默认写入仓库 build/Web；CMake 通过 --outDir 写入二进制树。 */
export default defineConfig({
    plugins: [Tailwind(), React()],
    resolve: {
        alias: { '@': Path.resolve(import.meta.dirname, './src') },
    },
    base: '/',
    build: {
        outDir: '../build/Web',
        emptyOutDir: false,
        sourcemap: false,
        manifest: true,
        // 共享依赖集中加载，路由入口继续按需下载。
        rolldownOptions: {
            output: {
                codeSplitting: {
                    includeDependenciesRecursively: false,
                    groups: [
                        { name: 'runtime', test: /[/\\]node_modules[/\\](react|react-dom|react-router|scheduler|@tanstack)[/\\]/, priority: 3 },
                        { name: 'controls', test: /[/\\]node_modules[/\\]/, priority: 2 },
                        { name: 'shared', test: /[/\\]src[/\\]/, minShareCount: 2 },
                    ],
                },
            },
        },
    },
    server: {
        host: '127.0.0.1',
        strictPort: true,
        proxy: {
            '/Operations': {
                target: 'http://127.0.0.1:9090',
                changeOrigin: true,
                configure(Proxy) {
                    Proxy.on('proxyReq', (Outgoing, Incoming) => {
                        const Origin = TrustedProxyOrigin(Incoming.headers, 'http://127.0.0.1:9090');
                        if (Origin) {
                            Outgoing.setHeader('origin', Origin);
                        }
                    });
                },
            },
        },
    },
});
