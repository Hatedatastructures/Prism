import { expect, type Locator, type Page } from '@playwright/test';

const MobileNames: Readonly<Record<string, string>> = {
    'Worker 受追踪分配表': 'Worker 分配记录',
    端口运行明细表: '端口记录',
};

/**
 * @brief 按当前视口宽度选择记录列表或表格。
 * @param PageValue 页面或限定范围的定位器。
 * @param Name 桌面表格名称，用于查找对应的手机列表名称。
 * @return 包含隐藏元素的列表或表格定位器。
 * @note 视觉断言还需检查元素是否可见。
 */
export function Records(PageValue: Page | Locator, Name: string): Locator {
    if (Name === '协议记录' || Name === 'Worker 列表') {
        return PageValue.getByRole('list', { name: Name, exact: true });
    }
    const Owner = 'viewportSize' in PageValue ? PageValue : PageValue.page();
    return (Owner.viewportSize()?.width ?? 0) < 768
        ? PageValue.getByRole('list', { name: MobileNames[Name] ?? Name, exact: true, includeHidden: true })
        : PageValue.getByRole('table', { name: Name, exact: true, includeHidden: true });
}

/**
 * @brief 选择表格或列表中的数据记录。
 * @param Directory 记录列表或表格定位器。
 * @return 不包含表头的记录行定位器。
 */
export function RecordRows(Directory: Locator): Locator {
    return Directory.locator('tbody > tr, :scope > li');
}

export async function ExpectAccountIdentity(Inspector: Locator, Id: string, Generation: string): Promise<void> {
    const Identity = Inspector.locator('dl').filter({ hasText: 'Generation' }).getByRole('definition');
    await expect(Identity).toHaveText([Id, Generation]);
}

/**
 * @brief 展开概览中已折叠的预览和详情。
 * @param PageValue 需要检查的页面。
 * @return 等待概览检查和展开操作完成。
 */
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
