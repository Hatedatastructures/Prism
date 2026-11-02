import { expect, type Locator, type Page } from '@playwright/test';

const MobileNames: Readonly<Record<string, string>> = {
    '协议类型运行明细表': '协议记录',
    'Worker 受追踪分配表': 'Worker 分配记录',
    '代理入口运行明细表': '代理入口记录',
};

/** @brief 选择当前宽度的唯一记录呈现；隐藏目录仍可核对数据，视觉断言显式使用 toBeVisible。 */
export function Records(PageValue: Page | Locator, Name: string): Locator {
    const Owner = 'viewportSize' in PageValue ? PageValue : PageValue.page();
    return (Owner.viewportSize()?.width ?? 0) < 768
        ? PageValue.getByRole('list', { name: MobileNames[Name] ?? Name, exact: true, includeHidden: true })
        : PageValue.getByRole('table', { name: Name, exact: true, includeHidden: true });
}

/** @brief 只选择真实数据记录，不将表头和展开证据当成业务记录。 */
export function RecordRows(Directory: Locator): Locator {
    return Directory.locator('tbody > tr, :scope > li');
}

/** @brief 手机次要分析默认折叠，展开后继续核对原有数据和跳转。 */
export async function OpenOverviewDetails(PageValue: Page): Promise<void> {
    await expect(PageValue.getByRole('region', { name: '运行状态与数据质量', exact: true })).toBeVisible();
    await expect(PageValue.getByRole('button', { name: '刷新', exact: true })).toBeEnabled();
    const Previews = PageValue.getByRole('button', { name: /^展开.*预览$/ });
    while (await Previews.count()) {
        await Previews.first().click();
    }
    const Summaries = PageValue.locator('#main-content details:not([open]) > summary');
    while (await Summaries.count()) {
        await Summaries.first().click();
    }
}
