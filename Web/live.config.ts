import { defineConfig } from '@playwright/test';

const Backend = process.env.PRISM_WEB_URL;
if (!Backend) {
    throw new Error('PRISM_WEB_URL 必须指向已经启动的 Prism Operations 地址');
}
const Base = new URL(Backend);
if (Base.protocol !== 'http:' && Base.protocol !== 'https:') {
    throw new Error('PRISM_WEB_URL 协议无效');
}

/** @brief 只使用调用方已启动的真实管理服务；不记录包含启动凭据的网络 trace。 */
export default defineConfig({
    testDir: './live',
    outputDir: '../build/WebQa/LivePlaywright',
    workers: 1,
    reporter: 'list',
    use: {
        baseURL: Base.origin,
        browserName: 'chromium',
        ...(process.platform === 'win32' ? { channel: 'msedge' } : {}),
        viewport: { width: 1440, height: 900 },
        trace: 'off',
        screenshot: 'off',
        video: 'off',
    },
});
