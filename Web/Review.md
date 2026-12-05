# Prism Web 设计审查记录

## 2026-12-03 连接、日志和配置按任务重排

新参考图的主工作区为灰白底和白色面板，颜色集中在数据和选中项。新版采用灰白与深石墨两套主题，面板和操作控件分别使用 8px 和 6px 圆角。首页把接入判定放在最上方，流量和连接趋势各有清楚的范围，右侧保留近期告警与资源采样。

- 连接清单顶部固定关键词、协议和状态筛选。协议分布根据已载入的连接计算，图例可直接筛选。连接详情使用完整工作区，返回清单时恢复筛选和焦点。进入详情沿用原清单的查询范围，避免因复制身份参数而重复读取同一份清单。
- 事件检索与日志独立排布，桌面将缺口与窗口状态放在侧边。入口、协议和线程页面突出各自的比较字段。资源页让实时采样和线程分配置于同一列，延迟、数据质量和容量各自分区。手机版的四个资源趋势入口完整显示。
- 账户、用户组和操作中心保留目录和选中详情。配置并排呈现草稿、校验、差异与应用，发布终态以目标 Generation 的读回结果为准。

### 验证

- `npm run check` 通过。Node 测试 115 项通过，含 6 项 Palette 检查。PrismWeb 命令登记的 58 个源码和脚本引用全部存在，`git diff --check` 通过。
- Edge 1440×900 和 390×844 完整回归共 334 项通过。两项仅适用于手机的用例在桌面跳过，均在手机通过。768、1280、1920、2265px 的 16 项宽度回归通过。最后修正手机资源标签与事件搜索占位后，相关路径复测 16 项通过。
- 66 次 axe 扫描报告 0 项自动违规，44 次包含待裁定项。按类别复核了图轴、表头、选中行、事件时间和编辑器文本，抽样最低对比度为 5.77:1。验证了搜索弹窗和手机导航抽屉的双向键盘循环，以及侧栏缩放的等效顶栏按钮。完整待裁定项与抽样读数保留在验收记录中。
- 52 张浏览器实拍覆盖全部 11 路由的桌面和手机浅深主题，以及连接筛选和详情状态。采集时各页无整页横向溢出和页面脚本异常。依赖审计将 React Router 更新到 7.18.7，将 cross-spawn 更新到 7.1.2，审计等级 high 的检查通过，仍报告 4 项中危。
- 测试使用本地 Vite、演示数据及 API 夹具。生产静态资源构建、真实管理端装配和实时数据表现尚待验收。

### 产物与清理

- 最终报告为本节。实拍和验收结果保留在一个证据目录。 [浅色连接](../build/PrismConsoleRedesign-20261203-100604-29f90543a0494ef0b704f026f119112d/visual-check/light-session-list-1440.png) · [深色筛选](../build/PrismConsoleRedesign-20261203-100604-29f90543a0494ef0b704f026f119112d/visual-check/dark-session-filters-1440.png) · [连接详情](../build/PrismConsoleRedesign-20261203-100604-29f90543a0494ef0b704f026f119112d/visual-check/dark-sessions-1440.png) · [浅色页面总览](../build/PrismConsoleRedesign-20261203-100604-29f90543a0494ef0b704f026f119112d/visual-check/review-light.png) · [深色页面总览](../build/PrismConsoleRedesign-20261203-100604-29f90543a0494ef0b704f026f119112d/visual-check/review-dark.png) · [手机关键状态](../build/PrismConsoleRedesign-20261203-100604-29f90543a0494ef0b704f026f119112d/visual-check/review-mobile.png) · [验收记录](../build/PrismConsoleRedesign-20261203-100604-29f90543a0494ef0b704f026f119112d/Verification.json)

- 按 PID、启动时间和命令行关闭本轮 Vite，复查时没有本任务的 Node 或 Edge 进程。仓库清理入口核对 48 项后清除了 983 个临时文件和 183,855,479 字节。最终保留 56 份证据，共 8,459,310 字节。单轮浏览器 trace 和原始日志已清理，汇总证据保留测试范围和结果。

## 2026-12-02 圆角、灰阶与首页细节

对照参考图取样核对外部灰底、暖灰侧栏、白色面板和暖白标题带。桌面外框、工作区、卡片和控件分别采用 14、9、6、5px 圆角。卡片标题和底栏沿用卡片边角，控件背景使用工作面的同组颜色。深色按相同层级配色。

首页告警时间对齐到右侧，运行快照改为一个分隔清单，指标卡内的值、趋势和跳转箭头参与正常排版。流量图以完整方格呈现下行，保留缺测空列，图例或采样浮层可读取精确曲线和速率。账户目录使用与详情一致的状态样式。

### 验证

- `npm run check` 通过，115 项 Node 测试通过，包含 6 项 Palette 检查和新增的缺测、零值方格条件。
- 最终 Edge 桌面和手机聚焦套件通过 76 项，包含 11 个路由的浅深主题、首页图表、主题、导航和账户详情。58 次 axe 扫描报告 0 项自动规则违规。结果保留待裁定项。实图、Palette 和键盘操作分别复核渐变与线条、控件对比度和焦点恢复。
- 实际打开 320、390、1280、1440px 浅深主题，确认未发生整页横向溢出。抽查外框、卡片、选择器和按钮的计算圆角，以及窄屏两张连接类指标卡的数字与底栏对齐。
- 初轮聚焦套件 95 项通过，手机浅色交互用例在配置页导航超时。串行复测的 10 项通过，最终套件再次通过该用例。验证环境为本地开发预览。

### 产物与清理

- 最终报告为本节。保留 5 份证据，共 1,433,695 字节。 [浅色首页](../build/PrismWebPolish-20261202-220925-aba11b272d5042d8a498c9ecb695fba0/final-light-1280.png) · [深色首页](../build/PrismWebPolish-20261202-220925-aba11b272d5042d8a498c9ecb695fba0/final-dark-1280.png) · [手机首页](../build/PrismWebPolish-20261202-220925-aba11b272d5042d8a498c9ecb695fba0/final-light-390.png) · [账户详情](../build/PrismWebPolish-20261202-220925-aba11b272d5042d8a498c9ecb695fba0/final-account.png) · [验收记录](../build/PrismWebPolish-20261202-220925-aba11b272d5042d8a498c9ecb695fba0/verification.json)
- 按进程身份关闭开发预览。清理本轮临时截图、缓存、报告和 trace 共 195 个文件、86,890,883 字节，复查了清理目标。

## 2026-12-02 暖灰白与石墨工作台

参照用户提供的首页和详情页面构图，桌面使用圆角外框、分组侧栏、侧栏搜索和精简顶栏。概览按接入核验、四项读数、流量图和右侧信息列表排列。方格填充来自下行采样，上行沿用虚线。近况短柱取快照已有采样，事件只预览当前进程已载入的警告和错误。账户详情的当前活动、累计流量和关联会话分别成组。

### 验证

- `npm run check` 通过。113 项 Node 测试通过，其中包含 6 项 Palette 检查。状态横幅渐变的两端分别检查对比度。
- 最后一轮视觉改动后，Edge 的桌面和手机聚焦套件通过 96 项。侧栏底部和图表对齐调整后，导航断点、图表键盘操作、账户首屏和主题复验通过 18 项。实图复核使用 1280、1440、390px，另外检查 320px 的页面宽度和主题持久化。
- 聚焦套件与展开状态共 62 次 axe 扫描，自动规则发现 0 项违规。待人工核对项保存在证据中。渐变文字和坐标轴按 Palette 检查，窄屏状态栏和可横向滚动的页签通过实际操作核对，对话框的 Tab 循环和 Escape 焦点恢复通过浏览器检查。
- 前一轮全量 Edge 套件 331 项通过、2 项按视口跳过、1 项失败。失败发生在桌面用户组测试切换选中对象后检查命令待定状态。以改版前视图代码对照单跑 1 次通过，当前代码桌面和手机各复跑 2 次均通过。全量结果保留该次失败。
- `npm ls --depth=0` 通过。`npm audit --audit-level=high` 报告锁定依赖中的 1 项严重、1 项高危和 4 项中危通告。生产资源构建和真实后端联调属于后续验收。

### 产物与清理

- 最终报告为本节。保留 5 份证据，共 1,083,894 字节。 [浅色首页](../build/PrismWebDesign-20261202-211957-aa90c52fc956412a90199b7ec101c978/overview-light-1280.png) · [深色首页](../build/PrismWebDesign-20261202-211957-aa90c52fc956412a90199b7ec101c978/overview-dark-1280.png) · [手机首页](../build/PrismWebDesign-20261202-211957-aa90c52fc956412a90199b7ec101c978/overview-light-390.png) · [账户详情](../build/PrismWebDesign-20261202-211957-aa90c52fc956412a90199b7ec101c978/accounts-light.png) · [验收记录](../build/PrismWebDesign-20261202-211957-aa90c52fc956412a90199b7ec101c978/verification.json)
- 按进程身份停止本次预览。清理测试缓存、临时截图、报表、日志和 trace 共 800 个文件、131,168,272 字节。复查了目标路径，临时产物已移除。

## 2026-11-21 暖白石墨工作台

用户反馈前一版视觉风格不合预期，随后选定暖白石墨与少量靛蓝。新版在整个应用使用这套色阶。侧栏和外框统一压低对比度，主工作面以细分隔和更明确的字重组织。账户、用户组、操作中心以及配置的摘要使用平面排版，目录、表格和编辑器占据主要空间。

- Linear 的改版展示了降低导航视觉重量及减少边框的做法。Prism 对应调整了内嵌工作面、侧栏和工具栏。 [Linear 官方设计文章](https://linear.app/now/behind-the-latest-design-refresh)
- Vercel 的可观测面板将读数与图表紧邻。Prism 将四项读数、图例和主流量曲线放在同一工作面，高亮图例时两条有效曲线仍可比较。 [Vercel Observability](https://vercel.com/docs/observability)
- Grafana 的改版展示了面板分组与主次。Prism 将接入核验、观测缺口和资源采样放在右侧，窄屏将核验区放在主图上方。 [Grafana 官方设计文章](https://grafana.com/blog/an-early-look-at-the-grafana-ui-refresh-building-a-clearer-more-consistent-user-experience/)

### 验收

- 类型检查通过，单元测试 114/114，其中色板 6/6。选中色阶上绿色状态的对比度在初检后修正，现有门槛保留。
- Edge 的 1440×900 和 390×844 全量共 330 通过、0 失败、0 不稳定。两项原有手机专属用例在桌面跳过，在手机通过。全量包含 58 次自动无障碍扫描，0 自动违规。32 次含待判定项。色板、真实截图、表格滚动、页签和 Radix 焦点测试分别补充复核。 [全量结果与待判定项](../build/WebDesign-20261121-182638-6d477a92424c46e1b49c3eb696faf67c/WarmWorkspace/Regression.json)
- 全量后收紧了缺测方向的图例状态，缩短了 1280px 下的 TCP 会话标签。最终源码在 390、768、1280、1440、1920、2265px 定向复验 54/54，通过浅深色首页、11 路由渲染与字号、首屏布局、账户详情和图例缺测。历史样本缺失的方向禁用高亮，已有数据继续显示。
- 实图中，1440px 主图绘图区高约 331px，底部在 704px。390×844 主图底部约 827px。1280px 的四项读数标签保持对齐。三个取样视口均无整页横向溢出。 [1440px](../build/WebDesign-20261121-182638-6d477a92424c46e1b49c3eb696faf67c/WarmWorkspace/Overview.png) · [1280px](../build/WebDesign-20261121-182638-6d477a92424c46e1b49c3eb696faf67c/WarmWorkspace/Overview-1280.png) · [390px](../build/WebDesign-20261121-182638-6d477a92424c46e1b49c3eb696faf67c/WarmWorkspace/Overview-Mobile.png)
- 已安装依赖与锁文件一致，审计为 0 高危、0 严重、4 中危通告。

验证使用本地 Vite、演示和受控 API。生产 Web 资源构建、真实实例联调及生产性能待验证。

### 产物与清理

- 最终报告为 `Web/Review.md`。
- 本轮 8 个证据文件共约 2.46 MiB，与前版对照保存在同一个证据目录。除上述实图和浏览器结果外，还保留了不同工作状态的截图。 [深色](../build/WebDesign-20261121-182638-6d477a92424c46e1b49c3eb696faf67c/WarmWorkspace/Overview-Dark.png) · [曲线高亮](../build/WebDesign-20261121-182638-6d477a92424c46e1b49c3eb696faf67c/WarmWorkspace/Overview-Focus.png) · [账户](../build/WebDesign-20261121-182638-6d477a92424c46e1b49c3eb696faf67c/WarmWorkspace/Accounts.png) · [配置](../build/WebDesign-20261121-182638-6d477a92424c46e1b49c3eb696faf67c/WarmWorkspace/Configuration.png)
- 本轮 Vite PID 50152 已退出，专用端口已关闭。临时运行目录、公开参考图截图及浏览器原始跟踪已清理。临时产物残留为无。

## 2026-11-21 控制台样式修复与视觉调整

基线为 `df06b61c` 上的当前工作树。改前截图确认 `OverviewWorkspace.css`、`AccessWorkspace.css` 和 `ConfigurationWorkspace.css` 缺少应用入口引用，桌面概览、账户和配置的内容退化为单列。三份样式已重新接入，`PrismWeb` 的构建依赖也登记了当前主题导入的五份本地样式。 [改前桌面首页](../build/WebDesign-20261121-182638-6d477a92424c46e1b49c3eb696faf67c/before-overview-1440.png)

- 首页将异常、观测缺口和核对入口合并到紧凑的状态区。即时读数共用一条工作面，流量图占主要宽度，资源采样和连接活动各自保留统计口径。上下行用文字、实线和虚线区分。 [Carbon 的仪表板布局指南](https://v10.carbondesignsystem.com/data-visualization/dashboards/)
- 全站统一标题、导航分组和当前页面定位。账户、用户组和操作中心衔接目录与所选对象，配置工作区显示编辑、校验和应用流程。320px 的账户关联表由表格容器独立滚动，提示和焦点随实际溢出呈现。
- 状态展开淡入 180ms，箭头和交互反馈使用短过渡。系统选择减少动态效果时，展开直接呈现。现有刷新反馈和历史图键盘读数保留，实时采样直接更新。 [W3C 的减少动态效果技术](https://www.w3.org/WAI/WCAG22/Techniques/css/C39)

### 验收

| 检查 | 结果 |
| --- | --- |
| 类型、单元、Palette | 类型检查通过。单元 114/114，其中 Palette 6/6 |
| Edge 桌面与手机全量 | `edge-1440` 和 `edge-390` 共 328 通过、0 失败、0 不稳定。两项手机专属用例按原规则在桌面跳过，在手机通过 |
| 其他宽度 | 768、1280、1920、2265px 定向检查 16/16，覆盖 11 路由、首屏、读数和账户详情。全量包含 767/768、1023/1024、1279/1280 断点 |
| 实际页面几何 | 390×844 首页主图绘图区底部约 843px。1440×900 账户首条关联连接行底部约 884px。320px 账户表格容器宽 254px，可滚动内容宽 760px |
| 无障碍 | 全量包含 58 次 axe 扫描，0 自动违规。32 次有工具待判定项，记录了 SVG 坐标、滚动阴影、局部遮挡和 Radix 焦点守卫。复核使用色板对比度、截图、表格滚动、页签滚动和键盘焦点检查 |
| 依赖 | `npm ls --depth=0` 通过。审计报告 0 高危、0 严重、4 中危通告，依赖文件无差异 |

排查轮为 316 通过、12 失败、2 跳过。失败包括账户和用户组描述列表语义、账户首屏高度、过期控件或文案定位、一次草稿差异检查和两处表格滚动。修复后，三浏览器并发运行出现一次 Windows `ERR_NO_BUFFER_SPACE` 和一次键盘滚动后阴影检查提前执行。用户组用例单独重复通过，表格测试等待原生 `scrollend` 后保留原有断言。最终全量使用两个 Playwright worker。 [Chrome 的 scrollend 说明](https://developer.chrome.com/blog/scrollend-a-new-javascript-event)

验证环境为本地 Vite、演示数据和受控 API 模拟。生产资源构建、真实实例联调及生产性能待验证。

### 产物与清理

- 最终报告为 `Web/Review.md`。
- 保留 9 个文件，约 2.37 MiB。 [桌面首页](../build/WebDesign-20261121-182638-6d477a92424c46e1b49c3eb696faf67c/Overview.png) · [手机首页](../build/WebDesign-20261121-182638-6d477a92424c46e1b49c3eb696faf67c/Overview-Mobile.png) · [深色首页](../build/WebDesign-20261121-182638-6d477a92424c46e1b49c3eb696faf67c/Overview-Dark.png) · [账户](../build/WebDesign-20261121-182638-6d477a92424c46e1b49c3eb696faf67c/Accounts.png) · [配置](../build/WebDesign-20261121-182638-6d477a92424c46e1b49c3eb696faf67c/Configuration.png) · [操作中心](../build/WebDesign-20261121-182638-6d477a92424c46e1b49c3eb696faf67c/Operations.png) · [320px 表格](../build/WebDesign-20261121-182638-6d477a92424c46e1b49c3eb696faf67c/Account-Table-320.png) · [浏览器结果与 axe 待判定项](../build/WebDesign-20261121-182638-6d477a92424c46e1b49c3eb696faf67c/Browser-Checks.json)
- 临时 Vite PID 34780 已退出，专用端口已关闭。本轮清理了 57 个临时目标，包括浏览器原始跟踪、缓存和重复截图。保留结果记录用例状态及 axe 待判定项。
- 临时产物残留为无。

## 2026-11-01 全站视觉与布局重设计

本轮按照用户批准的浅灰白画布与蓝色强调方案修改全部 11 个路由。当前设计以 [DESIGN.md](DESIGN.md) 为准；本节之后的 2026-10 记录仅保留历史依据，其中的旧配色、导航尺寸、首页页签和验收数字不代表当前实现。

统一 Palette、224px 桌面导航、56px 顶栏、最大 1600px 内容宽度和真实标题层级。移除未被入口导入的四份历史布局 CSS，主题映射与深色变体由 Theme 入口统一维护。Panel 区分独立工作面与内部章节，内嵌空态不再产生第二层卡片，表格只保留自身的横向滚动区域。

首页以状态、四项读数、流量、连接和最多三条的稳定资源预览组织；身份与判定依据可展开，异常和缺口保持可见。账户、组、操作中心在大屏使用连续目录详情工作面；Worker 使用全宽比较清单和下方详情。Session 无选中对象时全宽，指定目标不匹配时保留明确原因。入口、协议、资源、事件和配置分别围绕目录、比较、证据与编辑任务安排内容。

导航抽屉以 1024px 为界，业务目录切换以 768px 为界，大屏主从排列以 1280px 为界。手机目录复用同一份查询与选择逻辑；切换视口保留 URL 身份和精确草稿。表格只有实际溢出时才出现提示、Tab 入口与边缘阴影，提示换行不会扩大阴影。横向页签在焦点移动时只滚动自身容器，End/Home 后完整显示选中项。

### 浏览器发现与修正

- 深色默认页签的透明叠加背景使蓝色文字仅达到 3.27:1；改为 Palette 的选中背景，并增加蓝色文字在实际工作面上的 4.5:1 静态合同。
- Session 内联搜索框遮挡清除按钮；迁移共享 SearchField，使用互不重叠的布局，保留点击、键盘清除与焦点恢复。
- 表格阴影原先依赖提示的固定高度；改为只覆盖滚动区域，320px 真实多行提示也保持分离。
- 资源页签居中造成首项左裁切，键盘选择末项也未滚入视野；修正对齐，并按容器内距滚动聚焦项，保留严格的 1px 几何检查。
- 操作结果旁补齐重新查询入口与最近成功读取时间；只读取当前已核验操作状态，不重新提交命令。
- 图例和延迟分布增加明确的分组语义。旧 DOM、布局类名、断点和冻结计时器的测试同步迁移，身份、范围、草稿、确认、读回和错误断言保留。

### 实际验证

| 层级 | 本轮结果 |
| --- | --- |
| 类型检查 | `npm run check` 通过。 |
| Node 单元测试 | 114/114，通过；0 跳过。 |
| Palette | 6/6，通过，包含在单元测试中；普通文字 4.5:1、关键控件与图形 3:1 门槛未降低。 |
| 依赖 | `npm ls --depth=0` 通过；audit 高危/严重为 0，仍有 2 项低风险、4 项中风险通告，未强制升级依赖。 |
| Edge 全套 | 1440×900、390×844 共注册 328 项，326 通过、0 失败、0 flaky；2 项手机专属测试在桌面项目按原规则跳过，在手机项目均通过。 |
| 全路由无障碍 | 全套包含 11 路由×浅深色×双视口，以及搜索、导航、配置错误和额度表单状态；48 个测试产生 58 次 axe 扫描，0 自动违规。 |
| 中间宽度 | 768、1280、1920、2265px 共 20/20 布局回归通过，覆盖全路由、首页与账户几何。 |
| 断点 | 767/768、1023/1024、1279/1280 的 36 个独立用例在两个项目共运行 72 次，均通过，已包含在全套中。 |
| 表格与视口持续状态 | 表格 4 个用例、跨视口状态与页签 5 个用例，双端共 18 次均通过，已包含在全套中。 |
| 收尾复验 | 键盘交互 14/14；三个测试中的字段可见性补强后双端 6/6。 |
| 减少动态效果 | 实际刷新 RefreshCw 与初载 LoaderCircle 在普通模式存在 `spin / 1s / infinite`；reduce 后为 `0.00001s / 1`，没有运行中的动画。加载验证覆盖桌面与手机。 |

全套中的两个桌面跳过项分别是“手机端事件、Worker、资源和协议使用完整记录组件”和“手机端主从页面切换视图时保留当前对象与列表筛选”，没有为取得通过新增跳过或扩大超时。

axe 仍有 28 次扫描包含 `incomplete`：SVG/单字符坐标、表格边缘渐变、局部滚动中未显示的页签，以及 Radix 模态焦点守卫。完整结果保留，没有 exclude 或 disable。配色合同、实际截图、End/Home、真实方向键滚动、搜索焦点循环、抽屉首尾循环与 Escape 恢复分别补充证据；这不等于完整 WCAG 认证或逐项辅助技术审计。

### 人工视觉复核与证据

共查看 48 张截图，包括全部 11 路由在 1440/390px 的浅色页面、全部路由的桌面深色页面、部分手机深色页面及关键展开态。22 张浅色基础图已按最终导航文案与组件重新捕获，均从页面顶部开始：0 页面脚本错误、0 文档横向溢出、唯一 main。1440×900 首页首屏包含状态、核心 KPI 和完整主流量图；390px 首屏包含状态、KPI 和主趋势入口。

人工查看了账户额度调整、组改名与添加成员、配置 JSON 错误、Session 详情与关联资源、操作结果未知和重新查询。操作未知状态由浏览器内临时延迟/包装 Demo 读取构造，未改仓库数据实现；减少动态效果使用同类浏览器内存门控验证。

- [桌面首页](../build/WebQa/RedesignReview/home-1440.png)、[手机首页](../build/WebQa/RedesignReview/home-390.png)、[桌面账户](../build/WebQa/RedesignReview/accounts-1440.png)。
- [逐页截图清单与几何记录](../build/WebQa/RedesignReview/review-layout.json)。
- [汇总报告](../build/WebQa/redesign-review.json)、[最终全套结果](../build/WebQa/redesign-edge-final-results.json)、[axe 待判定项与复核说明](../build/WebQa/redesign-axe-summary.json)。
- [源码与测试指纹](../build/WebQa/redesign-source-manifest.json)记录基于 `38bdf139a259c00bec8e82beb765765a9f93c224` 的脏工作树；既有无关修改保留。

首轮全套为 218 通过、18 失败、2 跳过，完整失败记录同样保留在 `build/WebQa/redesign-edge-initial-results.json`。修复后先完成一轮 324 通过、2 跳过，再将资源页签回归纳入最终 326 通过、2 跳过的完整运行；不将不同轮次的通过数相加。

本轮仅执行 Vite 开发预览、Demo 与 API mock 合同验证。未执行生产 Web 构建、真实后端联调、C++ 构建/CTest、生产性能或远端 CI。没有提交或推送。临时 Vite PID 24696、根浏览器会话和各代理浏览器均已精确关闭，5175 已无监听；截图与检查报告保留在 `build/WebQa/`，本轮临时脚本和 CLI 日志已清理。

## 2026-10-24 全页面桌面打磨

本轮沿用首页已落地的灰紫画布、白色内容面与克制强调色。实际逐页打开全部 11 个路由，在 1440×1000 和 1280×1000 下采集并查看页面；主工作范围是其余 10 页。组件、信息顺序、选中与展开状态一起复核，未进行生产构建或重启现有 Vite/Prism。所有视觉截图均为演示数据。

| 页面 | 本轮调整 | 桌面实图 |
| --- | --- | --- |
| 资源分析 | Worker 比较和质量明细并排；数值右对齐，1280px 五列完整显示；统计范围保持区块弹层。 | [1440px](../build/WebQa/CurrentReview/pages-final-resources-1440.png) |
| 代理入口 | 数字、传输图标、ID 分层；入口按钮可选择流量，保留来源和时间范围。 | [1440px](../build/WebQa/CurrentReview/pages-final-ingresses-1440.png) |
| 协议分析 | 类型分布与实例速览合为连续分析面；缩短目录行高；趋势支持直接切换目标且刷新保持 URL。 | [1440px](../build/WebQa/CurrentReview/pages-final-protocols-1440.png) |
| Worker | 收紧目录宽度与条目间距，扩大详情宽度；对象标题、任务统计、全宽页签保持明确层级。 | [1440px](../build/WebQa/CurrentReview/pages-final-workers-1440.png) |
| Session | 主从区增加稳定分隔，累计上下行分层；完整身份使用可键盘关闭并恢复焦点的弹层。 | [1440px](../build/WebQa/CurrentReview/pages-final-sessions-1440.png) |
| 代理账户 | 搜索与状态筛选对齐；紧凑身份头、双向速率、余额分区、两列账本及额度调整单选组件。余额缺测和零总额均不画假百分比。 | [1440px](../build/WebQa/CurrentReview/pages-final-accounts-1440.png) |
| 用户组 | 成员操作对齐；趋势移入选中组的独立页签；目录、统计与成员范围保留在邻近弹层。 | [1440px](../build/WebQa/CurrentReview/pages-final-user-groups-1440.png) |
| 事件流 | 搜索、级别与资源过滤对齐；缺口保持可见，游标放入窗口说明；展开证据按字段对齐。 | [1440px](../build/WebQa/CurrentReview/pages-final-events-1440.png) |
| 配置 | 添加文件标题与同步行号，长文档滚动和文本编辑保持准确；差异展开、发布流程及焦点边界统一。 | [1440px](../build/WebQa/CurrentReview/pages-final-configuration-1440.png) |
| 操作中心 | 连续清单与结果检查区并列；状态、读取时间与重新查询对齐；身份展开和结果核对说明保持明确。 | [1440px](../build/WebQa/CurrentReview/pages-final-operations-1440.png) |

1280px 对应图位于相同目录的 `pages-final-<route>-1280.png`。额外实际操作并记录了 15 个状态：范围弹层、入口流量、协议目标切换、Worker 排空状态/空筛选、Session 阶段/身份、账户额度表单、组趋势/设置、事件展开/窗口说明、配置差异和操作身份/说明。独立浏览器没有发现页面 JS 错误；编辑器底部滚动时行号与文本 scrollTop 都为 4433。

验证：类型检查通过；单元与 Palette 共 100/100；依赖声明一致，审计 0 漏洞。完整 1440/1280/390 套件初次为 228 通过、6 个原有视口专用跳过、3 个旧首页 DOM 断言失败。采样时间原本就在新页头，检查更新为新位置及新标签，同时保留时间、缺测、历史区间和跳转上下文断言。最终受影响无障碍、修复项与新增行为共 45/45 通过；768/1920/2265 中间宽度与桌面布局另有 9/9 通过。未删除、跳过或放宽原有行为断言。完整记录见 [pages-validation.json](../build/WebQa/CurrentReview/pages-validation.json) 和 [交互记录](../build/WebQa/CurrentReview/pages-interactions.json)。

本轮是开发预览的实现与检查，不代表生产打包、真实后端联调或用户审美验收通过。

2026-10-23 逐页复审。范围：当前开发预览的 11 个路由，以及列表、详情、筛选、空值和错误状态。现行浅色主题是微冷中性画布（`#f3f3f6`）、白色导航与内容面、深墨文字，紫色 `#5749e9` 只负责品牌强调、选中状态和主图表；绿、琥珀、红分别保留成功、告警和失败含义。早期文稿里的暖白/石油青描述已经过时，以 `src/Styles/Palette.css` 为唯一现状。

## 2026-10-23 桌面视觉重设

这次以用户提供的 Magpie 图为主要依据，重新处理画布与白色内容面的关系、共享组件层级与各页阅读顺序。`awesome-design-md` 的 Linear 文档提供组件约束；生成概念只作构图参考，其中虚构的导航、连接记录和状态未加入产品。这一版尚待用户视觉验收，不把自动化通过表述为审美签收。

| 页面 | 当前调整与实图审查 |
| --- | --- |
| 运行概览 | 重排为四项核心读数带、流量与协议合并分析面、入口与资源容量两列；接入依据改为页头弹层，保留完整诊断和下一步入口。当前快照与历史窗口仍标明各自范围。 |
| 资源分析 | 图标标题、大读数与小单位；BytePool 明确占用块容量；Worker 当前值配相对自身峰值的比例条，不引入假历史。 |
| 协议分析 | 类型总数、分布总览和分项使用一致图例；目录给身份与覆盖说明完整宽度，绑定数靠右，1280px 无孤字换行。 |
| Worker | 连续可比较目录替换嵌套的小卡片；身份边界改为说明弹层，无匹配结果时详情区给出选择指引。 |
| Session | 白色指标带和详情工作区统一；范围提示降为中性行，连接阶段仍保留键盘展开与真实证据。 |
| 代理账户 | 额度余额与周期总额组成读数区；调整入口有图标、箭头旋转和明确展开状态；两类调整仍使用可操作的选择组件。 |
| 用户组 | 共用新指标带、紫色主操作与选中态；复核目录、成员选择、保存及组策略视图。 |
| 代理入口 | 共用指标带；承载与协议改为轻量标签，配置地址和实际绑定继续并列。 |
| 事件流 | 错误读数用失败色，警告与观测缺口用警告色；筛选、展开与当前窗口边界保持邻近。 |
| 配置 | 编辑器与发布检查器共享新面板层级；空差异区域收紧，保留编辑、校验、应用与读回顺序。 |
| 操作中心 | 状态未知的核对提示移入操作面板，与记录和重新查询操作放在同一区域。 |

视觉比对覆盖六点：灰紫画布/白面分层、白色导航与紫色选中、标题/读数/单位字阶、紧凑控件与分区、桌面列宽与对齐、语义状态和缺测数据。1440px 与 1280px 的 11 路由实图位于 `build/WebQa/CurrentReview/redesign-<route>-<width>.png`，使用演示数据。开发预览未发生整页横向溢出或页面脚本异常。

开发预览验证：类型检查通过；单元测试 100/100；Palette 4/4。完整 `edge-1440` / `edge-390` 套件首轮 150 通过、4 个按视口预期跳过，4 个检查发现同一处首页未选中标签对比度为 4.26:1；改为更深的语义文字色后，这 4 项复查全部通过。768/1280/1920/2265px 布局回归 12/12；资源零峰值不绘制比例条的专项与浅深色检查 8/8。保留全部原有断言与阈值。没有执行生产构建，没有重启 Vite 或 Prism。

实际复核了调额展开、统计说明弹层、Worker 键盘焦点/空结果和深色首页。截图与紧凑验证记录均位于 `build/WebQa/CurrentReview/`。以下保留先前迭代依据，不作为这次重设的验收数字。

首页最新构图以 `composition-overview-1440.png` 和 `composition-overview-1280.png` 为准。核心读数保留缺测；当前 RSS 与下方 RSS 峰值分别呈现；入口摘要显示真实绑定，配置监听地址在入口详情继续核对。状态依据弹层已验证键盘关闭后的焦点恢复。首页在 1440/1280/390px 的分区、刷新失败、缺测、浅深色及交互检查 24/24 通过；类型检查、100 项单测和差异空白检查通过。此次没有把首页专项结果当作全站重新验收。

## 先前迭代记录

- **颜色按面积和职责分配。** 浅色画布为 `#f3f3f6`，白色导航/内容面为 `#ffffff`，正文为 `#222229`；紫色 `#5749e9` 用于当前选择和主图表，青蓝 `#078bb8` 只用于次级曲线。边框和辅助文字保持中性，深色单独校准明度；未知、等待、警告与成功保留各自语义色。
- **文字重新分工。** Inter Variable 负责拉丁字母和界面数字，Noto Sans SC Variable 负责中文，JetBrains Mono 只用于 ID、地址、时间和代码。保留正文 16px、表格单元格 15px；大读数的数字与单位拆分层级，金额、字节和速率值仍使用原有格式化结果。
- **结构降低嵌套。** 208px 侧栏、52px 顶栏、24px 桌面内容边距。面板使用单层白色内容面、轻边框与统一内距；汇总读数采用连续统计带，目录和详情根据实际对象关系组织，不把每一行都装进卡片。
- **控件统一。** 搜索支持一键清除并恢复输入焦点；筛选和时间范围共用带键盘导航、选中标识、Escape 关闭及焦点恢复的 Radix Select。额度字段和其他表单项复用显式标签、帮助文本与错误关联；确认对话框展示当前操作、进度状态，并区分明确失败和结果待核实。无数据读取失败提供重试；旧数据刷新失败会标明它是上次成功读取的快照。原生复选框使用主题色。
- **操作流程可解释。** 用户组的成员选择先形成草稿，显示原组与目标组，再显式保存；切换对象不会携带旧组的改名草稿。配置页由编辑器和发布检查器构成，显示编辑、校验、应用步骤以及字段差异。等待服务端结果时不把已受理标为完成，读回期间保护草稿。
- **图表遵循数据类型。** 实时流量、延迟和活动数按各自的单位绘制；计数图使用整数量尺，避免把小数四舍五入后出现重复轴标签。鼠标和键盘均能定位采样点。

## React 组件方案

React 负责把状态组合成界面，本身不附带有主题样式的控件库。Prism 已使用 Radix Primitives 的选择器、页签和对话框；这个包提供的是无样式交互构件，焦点管理和键盘行为交由组件处理，界面需要产品自己的样式。[Radix Primitives 介绍](https://www.radix-ui.com/primitives/docs/overview/introduction)

Radix Themes 则是另一个包含整套样式、theme tokens、全局 CSS 和 `Theme` 容器的现成组件库。[Radix Themes 安装与使用](https://www.radix-ui.com/themes/docs/overview/getting-started)把它与目前 `Palette.css` 的中性色、布局面板、语义状态层叠，会引入第二个表层系统；目前保留 Radix 的交互构件，在上面建立少量带明确业务接口的共享 React 组件，并由唯一 Palette 决定颜色。对输入项按 Label、说明、错误和禁用状态组合；按钮、弹窗和下拉框按同一尺寸、焦点与进度状态处理。它参考 shadcn/ui 常见的组合方式，但没有把其 Tailwind 依赖引入这个没有 Tailwind 的代码库。[shadcn/ui 组件清单](https://ui.shadcn.com/docs/components)

实际实施完成情况与待复核组件状态以当前浏览器截图和验收记录为准；库的名字本身不能作为视觉质量证据。

生成的视觉概念只用于验证材料、版面和信息层级。实际页面不采用生成图中的虚构资源容量、统计值或不存在的操作；实际浏览器截图才是实现证据。

## 配色研究的结论

不能从“网络工具”直接推出“应该使用蓝色”。界面颜色首先服务阅读层级、对象定位、状态识别和操作反馈。产品识别色是后续选择，不应同时染色背景、文字、边框和全部图表。

1. **先确定灰阶的用途与面积。** Radix 区分中性灰与有色相的灰；它明确提醒多种彩色状态控件可能与饱和背景冲突。初版蓝灰候选的问题是把同一种色相扩散到太多界面层。原参考图的可借鉴点是暖冷极轻的底材、清楚的深色内容，以及局部状态色，不是整页套色。[Radix 配色组合](https://www.radix-ui.com/colors/docs/palette-composition/composing-a-palette)
2. **背景、交互状态、边框、正文需要不同的明度角色。** Radix 的 12 阶色板分别对应背景、hover/selected、边框、实色和文字。它是一种职责分配方法，不意味着直接取任意阶数就能通过项目全部对比度约束。[Radix 色阶用途](https://www.radix-ui.com/colors/docs/palette-composition/understanding-the-scale)
3. **降低辅助结构的视觉重量。** Linear 2026 年的实际改版降低了侧栏显著程度，减少边框和额外图标装饰，并把偏蓝基底往低饱和、稍暖的灰色调整；该团队也指出过暖会显得浑浊。这支持减少色偏与结构噪声，不证明某个 Hex 就一定适合 Prism。[Linear 2026 改版](https://linear.app/now/behind-the-latest-design-refresh)
4. **用感知明度检查色阶。** RGB/HSL 数字等距不代表视觉等距。Oklab 把感知明度、色度与色相分开，适合比较浅深主题的层次。它不能代替 WCAG 对比度计算，也不能给出“美观合格分”。[Oklab 原始说明](https://bottosson.github.io/posts/oklab/)、[Linear 主题生成经验](https://linear.app/now/how-we-redesigned-the-linear-ui)
5. **品牌、数据与状态各有语义。** Spectrum 强调有目的地分配颜色，并要求状态有文字或图标配合。Carbon 将分类数据、连续数值和告警颜色分别处理。Prism 的上行/下行不应被误读为成功/失败，线型和图例仍需保留。[Adobe Spectrum](https://spectrum.adobe.com/page/color/)、[Carbon 图表配色](https://www.carbondesignsystem.com/building-blocks/data-visualization/color-palettes)

## 当前设计边界

- 内容面保持清楚的中性白或低色偏深灰，背景只负责分层。正文、单位、辅助说明不统一染成品牌色。
- 主操作、键盘焦点、当前选择与曲线不必共用一个实色 token；先定义角色，再决定是否共享颜色。
- 状态色始终保留“正常、警告、失败”含义；未知、已受理、等待完成不能用成功色。
- 图表基色先按系列辨识与层级检查，深色主题单独调明度与色度，不把浅色主题简单反相。
- 文字可读性维持既有正文 16px、表格单元格 15px 合同。局部标签可以紧凑，不能靠全站缩字获得密度。
- 在账户列表、连接详情、资源图表和告警场景中同时验证背景与颜色面积；单个首页不能作为最终设计证据。
- 新主题必须在完整页面中复核，不将“对比度通过”描述为“用户已认可外观”。

## 逐页复审结果

以 1440px 桌面整页为主要设计验收视口，逐一复查 11 个路由；390px 窄屏只做兼容回归，不反过来决定桌面版式。短列表保持真实高度，不添加演示记录填空；所有页面继续使用一致的白色导航、页面标题、低对比分隔线、状态色与表单焦点规则。最终验收以开发预览的逐页截图和交互验证为准。

| 路由 | 当前问题 / 数据边界 | 本轮优化 |
| --- | --- | --- |
| `/` 运行概览 | 一页中流量、Worker、入口、账户、延迟、协议、事件、质量同时争夺注意力，首页滚动过长。首页首要任务是观察流量、连接与资源。 | 将内容分为「实时运行」「代理资源」「诊断记录」三组键盘可操作页签。默认只呈现流量、连接、资源占用与入口状态，其他数据仍在同页可达。 |
| `/events` 事件流 | 示例只有 5 条记录，表格下面留白明显；这些空白来自短列表，不能靠假数据补足。实时事件已有暂停追随和手动刷新。 | 保留高密度表格、覆盖/丢弃缺口提示和显式记录范围；后续只在真实记录增多时验证分页与自动追随，不增加占位图表。 |
| `/resources` 资源分析 | RSS、受追踪分配、BytePool、观测完整性口径不同；实时 API 没有公开历史窗口查询，不能让趋势面板反复请求不存在的接口。 | 保留按资源域组织的摘要、Worker 分配表和覆盖说明；历史组件按 Bootstrap capability 决定是否请求，未开放时显示紧凑的中性说明，时间范围控件也明确禁用，不画虚构曲线。 |
| `/ingresses` 代理入口 | 监听表和下方三张配置卡重复展示传输与代理协议，让单一入口信息分散在两处。 | 把配置 ID、传输、配置监听、实际绑定、连接数、承载方式、代理协议、状态收在同一条记录中，移除重复卡组。窄屏卡片保留相同字段。 |
| `/protocols` 协议分析 | 同名配置实例会共享协议类型统计；实例流量不能当成可相加的独立值。真实历史 API 当前未开放。 | 保持「类型分布」与「配置实例」两层，明确类型共享与覆盖范围；趋势面板对未支持实例显示实际能力状态。 |
| `/workers` Worker | 列表用于横向比较，详情包含任务、Session、账户和操作；当前数据不提供 CPU 负载。历史窗口接口未开放。 | 桌面保留比较表；手机将状态卡片与详情切为两步视图，选择后聚焦返回入口，返回后复位目录焦点。主卡只留接收状态、活动任务和邮箱容量，累计拒绝/失败/丢弃收进展开区。 |
| `/sessions` Session 追踪 | 实时接口只返回活动 Session，并按单调递增 ID 游标从较早记录开始；短连接若在读取前结束就不会进入该清单。实时 `Draining` 是进程阶段，不是连接独立状态。 | 新增列表轮询暂停/恢复、手动刷新和最近成功读取时间；手机详情切为单独视图，收起只服务列表的搜索/筛选与范围说明，但保留刷新入口和快照时间；选择与返回均有明确焦点落点。最新优先/已结束 Session 仍需后端新查询契约。 |
| `/accounts` 代理账户 | 主从结构清楚；额度账本字段与额度读写能力未由当前实时 API 提供。 | 未开放时不请求额度、不显示零额度、不允许提交。手机先显示目录，选择后单独呈现用量/策略/连接/趋势与撤销确认；返回保留筛选和账户身份。 |
| `/user-groups` 用户组 | 成员搜索和计数只覆盖已载入账户范围；历史归属无法从当前 API 还原。 | 保留成员预览、待保存归属与策略配置；手机目录与组详情切为两步视图，返回保留当前组及草稿上下文；已载入范围持续提示，未开放历史统一呈现中性能力说明。 |
| `/configuration` 配置 | 编辑、差异、校验和应用需要保持严格顺序，无法通过“漂亮”动画掩盖结果未知。 | 保留编辑器与发布检查器两栏，差异紧邻校验/应用流程；草稿来源改变、错误与未决结果继续锁定正确操作边界。 |
| `/operations` 操作中心 | 示例只有 2 条近期操作；未知终态需要核对，不能因列表稀疏而制造总览指标。 | 保留操作 ID、目标身份、重新查询与未知状态说明；手机将详情和记录列表分开，返回入口不再挤压面板标题，列表/详情焦点可键盘连续追踪。 |

### 跨页面接口边界

- Bootstrap 当前没有 `history.read`、`search.read`、`accounts.usage.read` 或 `accounts.usage.adjust`；实时管理路由也没有 History、Search、AccountUsage、UsageAdjustments。HistoryPanel 与全局搜索只在能力已确认后发请求；历史时间范围会明确显示不可用；额度组件已有相同的能力门控。内部存储或额度账本不等于 Web API。
- 账户、Worker、Session、组和协议筛选大多只作用于已载入游标页；文字和计数必须标出局部范围。界面不把它们说成全局查询。
- 实时 Session 列表并非最新优先。前端重新排序已载入页面无法改变服务端首批游标，因此当前使用范围提示；不要加一个看似可用但实际无效的“最新”排序按钮。
- 行内/趋势的缺测值、请求错误、未开放能力和真实零值继续分别呈现；不通过紫色/绿色等颜色单独表达状态。

### 字体与动效

字体资源采用 Inter Variable、Noto Sans SC Variable 与 JetBrains Mono Variable。中文变量字体文件名中的内部家族名包含 Thin 字样，不能据此推断渲染字重；需结合实际 CSS 字重和浏览器字体检查。新增页签和状态提示沿用可见焦点、键盘切换与 `prefers-reduced-motion`，不增加列表重排动画。

## 验收边界

### 2026-10-23 逐页截图复核与本轮修订

本轮以当前 Vite 开发预览对 11 个路由分别检查了 1440px 桌面和 390px 手机布局，再对有具体问题的页面改组件并重截。最新桌面、手机首屏与五个手机详情截图保存在 `build/WebQa/CurrentReview/current-*.png`。下表把浏览器观察与实现决定合在一起，避免用通过测试数量代替视觉判断。

| 路由 | 复审结果与本轮决定 |
| --- | --- |
| `/` | 三个任务页签保留；事件缓冲从较早序号开始，诊断页改称“事件首批样本”，明确它不是最新记录。手机端示例提示改为两行栅格，说明和“切换真实实例”不会挤在一行造成尾字孤行。 |
| `/events` | 桌面保留便于比较的高密度表格；手机改为事件记录卡片，时间、级别、内容、关联资源和详情展开集中在一条记录中，避免 840px 表格挤进 320px 容器。 |
| `/resources` | 移除把同一 ResidentBytes 分别展示成 RSS 与工作集的重复读数；详情合并为“资源质量”下的内存和观测两个分区。补充真实 DTO 提供的 BytePool 可用块与单块大小。手机 Worker 分配改为卡片，覆盖说明可逐行展开。 |
| `/ingresses` | 保留按入口汇总配置监听、实际绑定、连接数、承载、协议和状态的单行结构；桌面表格与手机记录卡字段一致，没有再次拆回重复能力卡片。 |
| `/protocols` | 同类实例共用的活动量和流量不能显示成各实例独立用量；未提供统计归属时表格只显示实例身份与绑定数。类型、实例、趋势改用可访问页签切换，窄屏实例改为记录卡片。 |
| `/workers` | 桌面比较表与手机 Worker 卡使用一致字段；手机详情独立呈现，选择后焦点移到返回，返回后回到清单。累计量放在展开区，避免首屏塞满数字。 |
| `/sessions` | 桌面主从布局与完整身份深链保留；手机详情独立呈现，列表搜索/筛选收起，刷新按钮、成功快照时间、精确身份和返回路径仍可用。快速离开活动清单的连接仅在前后同一实例和过滤范围都被采样时进入本页留存，并继续精确核对身份；UI 不宣称它已经关闭。 |
| `/accounts` | 目录与所选详情、用量页签及撤销确认保留；手机从目录进入详情，返回保留 q/filter 和 account ID；未开放额度读写能力时不显示假额度。 |
| `/user-groups` | 组目录、成员归属草稿、明确保存和策略来源边界均保留；手机从目录进入详情，返回保留组 ID 和上下文，已载入范围说明贴近搜索与成员列表。 |
| `/configuration` | JSON 编辑、差异、校验和应用顺序清楚；演示配置为空差异时有明确下一步说明。未加入会遮挡长 JSON 编辑的固定操作条。 |
| `/operations` | 记录列表和所选操作状态形成主从关系，手机详情用独立的返回行避免挤压标题；受理、待终态、失败与结果未知继续区分，短列表不补造记录或指标。 |

本轮实时预览响应为 HTTP 200；另用开发预览浏览器逐页截图和检查新卡片、协议视图切换。未重启 Vite 或 Prism，也未执行生产构建。`/resources` 与 `/protocols` 在开发预览可打开，但 C++ [Catalog.cpp](../Src/Prism/Operations/Web/Catalog.cpp) 的 `IsPage` allowlist 尚未包含这两个路径；生产静态资源直达/刷新需要单独修正此路由并按仓库规则验收。

### 桌面优先续审

纠偏后的这一轮先用 1440px 桌面整页截图复核全部 11 个路由，再抽查运行概览的 1280px 桌面断点；窄屏没有承担设计决策。桌面复核发现首页连接活动和资源占用分处不同网格行，导致主流量图旁出现空洞。现将两项摘要收为右侧纵向区域，并让入口状态横跨内容区；同时修正 1180px 以下首页网格断点的覆盖优先级，防止固定桌面列在中间宽度继续挤压内容。短列表继续按真实条数显示。

本轮更新截图保存在 `build/WebQa/CurrentReview/round2-*-desktop.png` 与 `round3-overview-1440.png`、`round3-overview-1280.png`。首页改动后 `npm run check`、`npm run check:palette`（4/4）和 `git diff --check -- Web` 通过；`edge-1440` 与 `edge-1280` 的概览交互/主题无障碍定向套件各 6/6 通过。较早的完整桌面/手机 E2E 套件为 148 项通过、2 项按视口预期跳过，浅/深主题无障碍套件 48 项通过；首页网格修改后另对两个桌面断点定向复核。截图使用演示数据，未重启 Vite 或 Prism，也未执行生产构建。

未执行生产构建：仓库 `AGENTS.md` 要求构建前取得明确同意，前次用户授权范围限定为开发预览验收；未重启 Prism 或 Vite，也未发送真实后端写操作。自动化结果只证明已覆盖的行为与布局，不代替用户对视觉结果的评价，也不等同生产资源服务或真实管理 API 验收。

### 2026-10-23 桌面 Session 快速变化复核

在 1440px 桌面画面中，连接目录增加「当前活动 / 本页最近离开」页签；后者只保存本次打开页面实际观察到、随后从相同实例和相同过滤范围快照中消失的最多 20 条，5 分钟后过期。切换过滤范围、Prism 实例或进程 incarnation 会立即清除旧范围记录；手动清空则以当前活动集合建立新基线，避免下一次轮询把已清记录重新加回。

从当前快照消失只显示「未见于最新快照」。选中记录后按完整 Process、Generation、Worker、Account、Session 身份重读；只有精确查询确认不在活动清单中，详情才显示已退出当前活动清单并隐藏取消操作。该页面记录不等同持久历史，不会补回两次采样之间创建并结束的短连接，也不会把活动列表缺项直接当成连接关闭。

实际桌面截图位于 `build/WebQa/Playwright/ProductionQuality-Session--4a023--a-missed-session-as-closed-edge-1440/session-observed-exit.png`。新增路径覆盖 1280、1440、1920、2265px 桌面 E2E，并验证 Radix 页签方向键、Popover Escape 焦点恢复、清空留存后的下一轮轮询、列表范围变更和精确身份复核；更新后的设计合同见 [DESIGN.md](DESIGN.md)。

最终开发预览验收：`npm run check` 通过，`npm test` 100/100，`npm run check:palette` 4/4，`git diff --check -- Web` 通过；当前完整桌面 `edge-1440` E2E 为 74 通过、2 个手机专用用例按视口跳过，Session 快速变化场景在 1280/1440/1920/2265px 为 4/4，Session 浅/深色无障碍场景在 edge-1440/edge-390 为 4/4。没有执行生产构建；Vite 与 Prism 均未重启。

### 2026-10-23 awesome-design-md 桌面组件复核

本轮确认本机已安装 `awesome-design-md`，实际采用它的 `design-md/linear.app/DESIGN.md` 作为组件层级参考：保留 Prism 的浅色白工作区与现有主题色，借鉴克制强调色、紧凑数字层级、细分隔和减少重复控件；不套用 Linear 的深色品牌画布，也不照搬品牌布局。1440px 是主复核视口，1280px 只用于桌面断点回归。

- `/protocols` 默认视图把活动 TCP Session 类型分布与已载入实例目录并排放置，避免为比对两个口径来回切页。实例搜索同步 `protocol_q`，随 URL 保存；清空后焦点回到搜索框。覆盖范围改为 ID 旁直接可读的文字；当整批接口都未标出实例独立统计时，由区块说明一次表达，移除每行重复的“统计范围”和“实例统计未提供”按钮/标签。分布仍只使用协议类型数据，实例统计只在接口明确标识 `Kind=instance` 时展示；没有扩大或估算任何统计归属。
- `/resources` Worker 分配范围移至区块级说明入口，弹层内按 Worker 展示真实覆盖文字；比较表保留 Worker、当前、峰值、分配次数和释放次数，不再为每一行重复打开相同范围控件。资源域仍分开显示，不把 RSS、PMR 与 BytePool 合并成一个数值。
- 桌面截图使用演示数据，实际检查了 [资源页](../build/WebQa/CurrentReview/resources-scopes-refined-1440.png) 和 [协议页](../build/WebQa/CurrentReview/protocol-scope-refined-1440.png)。协议页短列表保留真实四项，不补造行数来填充页面；完整目录及后续游标仍可通过目录视图访问。

本轮验证：`npm run check` 通过，`npm test` 100/100，`npm run check:palette` 4/4；协议与 Worker 资源口径用例在 `edge-1280` 与 `edge-1440` 共 4/4 通过；完整 `edge-1440` E2E 为 75 通过、2 个手机专用用例按视口跳过，无失败。截图为本地演示数据，不代表 Prism 后端的实际统计；未构建生产资源，也未重启 Vite 或 Prism。

随后修正共享流量历史图：每个纵轴刻度现在明确使用 `B/s`、`KiB/s` 或 `MiB/s`，保留以 1024 换算的既有数值口径；刻度栏加宽以容纳完整单位。实际截图检查了 [1440px](../build/WebQa/CurrentReview/protocol-trends-units-1440.png) 与 [1280px](../build/WebQa/CurrentReview/protocol-trends-units-1280.png)，标签可读且图线未被挤压。新增浏览器断言验证流量轴单位。最终 `npm run check` 通过、`npm test` 100/100、`npm run check:palette` 4/4；包含该共享图表改动后的完整 `edge-1440` E2E 再次为 75 通过、2 个手机专用用例按视口跳过，无失败。未执行构建，开发服务器与 Prism 均保持原进程。

### 2026-10-23 桌面主从与证据密度续审

本轮再次按本地 `awesome-design-md` 的 Linear 参考检查 11 个路由，以 1440px 作为版式判断视口、1280px 作为第二桌面断点，窄屏只做既有流程回归。Linear 参考文档指导克制强调色、对齐、分隔和数字层级；Prism 仍使用自身 Palette 与浅色工作面。没有把“使用参考”当成外观验收结论，以下调整都在浏览器截图里复核。

- `/workers` 默认改为桌面主从工作区：左侧紧凑可选清单显示状态、活动任务、邮箱占用和累计拒绝/失败/丢弃；右侧首屏显示所选 Worker 的完整代次、队列、派发、任务、Session/账户关联和排空入口。完整横向比较表放到同页“完整对比”页签；选择比较行会回到详情工作区，`worker_view=compare` 可分享。1440px 下两张趋势图并排；1280px 将图表纵向排列，避免轴单位和标题挤压。手机继续使用原来的列表/详情步骤。
- `/sessions` 将重复的长时间线与二次展开明细合成逐阶段摘要行。时间、阶段名称、状态和耗时在一行对齐；键盘或点击展开单条记录后查看相对时间、Span、Parent、Worker、Account、Stream、Task 与实际属性。耗时缺失仍显示“未提供”，没有估算填充。
- `/protocols` 类型分布在并列面板内改为四行纵向排列，与右侧四条实例目录采用一致节奏，避免两行分布下方的大块空洞。统计仍按类型而非配置实例归属。
- `/resources` 将直接影响数据含义的摘要、覆盖和观测质量说明提升到 13px；主读数、采样身份及口径仍分区呈现，没有添加无来源的历史曲线。

实际开发预览截图：[1440px Worker 工作区](../build/WebQa/CurrentReview/desktop-workers-1440-final.png)、[1280px Worker 工作区](../build/WebQa/CurrentReview/desktop-workers-1280-final.png)、[1440px Session 阶段行](../build/WebQa/CurrentReview/session-trace-compact-1440-final.png)、[1440px 协议分布](../build/WebQa/CurrentReview/protocol-distribution-1440-final.png) 和 [1440px 资源页](../build/WebQa/CurrentReview/resources-1440-final.png)。这些截图使用演示数据。

最终验证：`npm run check` 通过，`npm test` 100/100，`npm run check:palette` 4/4，`git diff --check -- Web` 通过；桌面 Worker/Session/协议精修用例在 `edge-1280` 与 `edge-1440` 为 6/6 通过；完整 `edge-1440` 与 `edge-390` E2E 为 154 通过、4 个按视口设计预期跳过，无失败。该完整套件包含 11 路由的浅色/深色无障碍检查。未运行生产构建；未重启 Vite 或 Prism。


### 2026-10-24 桌面组件续作

本轮承接关联聊天中断前的账户页设计稿，依据用户的白侧栏、灰紫画布和克制紫色方向，以及 awesome-design-md 的 Cal.com / Linear 组件层级参考，落实连续工作面和分段控件。没有重新替换框架或安装组件库；复用已存在的 Radix 行为基础，参照 [shadcn/ui Tabs](https://ui.shadcn.com/docs/components/radix/tabs) 与 [Radix Tabs](https://www.radix-ui.com/primitives/docs/components/tabs) 的结构和键盘约定。

账户目录改为首字头像、名称、ID、组与连接数和状态组成的整行按钮；短名称通过 aria-describedby 关联完整状态，选择、读屏和键盘操作一致。账户头、分段页签、余额与上下行速率形成顺序；1280px 仍并排显示余额和速率，1180px 以下分行。额度调整按类型选择、字节量、原因、确认排列，未改变 revision、能力与结果核对。零额度或缺失余额仍不绘制虚假占用比例。

用户组的目录与详情使用同一工作面；成员默认展示身份、流量与当前组，按需展开分组编辑，取消清除本次草稿并恢复入口焦点。Worker 目录放大身份与关键读数；操作中心移除内部目录外框及重复的命令/目标事实。共享详情页签使用白色选中面、紫色标记与明确焦点；其他页面沿用自身任务结构。

Session 的指定目标未解析时仍在右侧核对原始身份和留存证据，活跃详情与待核对区保持独立语义；不放宽 Process、Generation、Worker、Account 的匹配。事件没有完整操作来源身份时仅显示原操作 ID 和操作中心核对入口，不用当前实例补造历史身份。

视觉复核使用 Playwright CLI + 本机 Edge：本会话没有可用 Browser/IAB 工具。11 个路由均实际打开并逐页查看截图；1440px 全页横向溢出均为 0；额外查看了 1280px 账户、用户组、Worker 与协议页，以及额度展开、成员换组、Session 未命中和深色账户状态。原设计稿尺寸 1505 × 1045；已按同尺寸采集并与稿件在 view_image 中对照。

| 比较点 | 本轮处理与保留差异 |
| --- | --- |
| 工作面 | 账户目录与详情合为一个白色平面，以竖线分隔；去掉重复的账户详情标题。 |
| 对象头 | 首字头像、主名称、ID、组与连接数逐级排列；目录保留真实上下文，未省略身份信息。 |
| 页签 | 分段容器、独立选中面和高对比紫色标记，保留方向键、焦点和减少动态效果。 |
| 数值与单位 | 余额主读数、周期总额、速率并排；不按设计示例伪造更宽的极小使用比例。 |
| 控件与表单 | 调额入口按需展开，类型选择、输入和确认对齐；危险操作单独保留在底部。 |
| 配色与文字 | 沿用唯一 Palette；保留演示数据提示、统计范围和完整身份说明；没有采用稿件中的装饰性汇总图标或更宽侧栏。 |

首屏文字核对：保留生产页面的标题、导航、字段和演示提示；去除重复标题与重复事实；“到操作中心核对”是修正不可验证深链后明确的新入口。没有新增业务指标或产品宣称。对应实际截图为 [账户](../build/WebQa/CurrentReview/continued-accounts-1440.png)、[用户组](../build/WebQa/CurrentReview/continued-user-groups-1440.png)、[Worker](../build/WebQa/CurrentReview/continued-workers-1440.png) 和 [Session 指定目标](../build/WebQa/CurrentReview/continued-session-missing-1440.png)。

验证过程保留原断言：换组测试增加显式展开和取消的用户步骤，继续验证受理到终态期间所有写控件锁定；初次整体验收发现 Session 状态区错误复用活跃详情类，随后拆分，既有“不存在活跃 inspector”的断言保持不变。完整最终结果另列于下方。

源码基线：HEAD 8bb25db380cb3a2ff25421c62833e9137d635178 加现有工作树；99 个 Web 源码、测试和依赖登记文件的集合 SHA-256 为 66bf379469b18a64b5a04e2eeaee9f501f758b39e0a897cd30defb0a3ff6c0ac，逐文件记录见 [源码清单](../build/WebQa/CurrentReview/continued-source-manifest.json)。本轮使用 source=demo 与独立 API mock 验证前端，不代表真实 Prism 后端联调、生产构建或生产性能验收。




最终验证：资源采样范围的语义角色收尾前，Edge 155 完整 E2E 为 176 项（172 通过、4 项按视口预期跳过、0 失败或不稳定）；之后给采样元数据补上具名 group 角色，桌面/手机、浅/深色组合6/6通过。完整测试原始报告保存在[完整 E2E 基线](../build/WebQa/CurrentReview/continued-full-playwright-results-before-resource-group-fix.json)，资源修正后的补测报告见[资源页补充结果](../build/WebQa/CurrentReview/continued-resource-a11y-playwright-results.json)。完整 E2E 报告中58次 axe 扫描无自动违规；资源语义修正后4次 axe 扫描也无自动违规。修正后的报告没有再标记资源快照为 aria-prohibited-attr，剩余2条是运行态 Process 与 Generation 之间的装饰分隔点导致的 Axe 无法自动裁定项；分隔点不承载身份值或状态，两侧身份正文仍有对比度，截图与 Palette 计算已人工复核。图轴文字人工核对了真实截图与Palette对比度；焦点隐藏提示来自模态框和导航抽屉打开时的焦点守卫，Tab陷阱和Escape焦点恢复由交互测试覆盖。结果不构成完整WCAG认证。

类型检查、npm test（100/100）、Palette（4/4）、npm ls和高严重级npm audit（0个漏洞）通过。768、1280、1920、2265px的全工作区与Session回归20/20，概览断点4/4。1440px逐页检查的11个路由整页横向溢出均为0px。源码指纹与逐文件哈希见[清单](../build/WebQa/CurrentReview/continued-source-manifest.json)，机器可读摘要见[验证结果](../build/WebQa/CurrentReview/continued-verification.json)。未运行生产构建或真实Prism后端联调。


### 2026-10-24 账户页第二轮桌面重构

再次按用户的方向重做账户页首屏。使用 Magpie 截图的白色内容面、冷灰画布和克制紫色作为外观参考，沿用 Prism 的白侧栏与颜色 Palette；本次重点是拆掉四块汇总卡，改为无边框范围读数，并让账户身份、余额和速率构成主体。账户页详情从外框卡片变为平面工作区，仅在目录与详情之间保留竖向边界。详情页签使用文字加紫色细下划线，桌面中间尺寸仍保持主从结构。

账户统计及目录范围保持可见，加载失败和总数未知状态有自己的说明。可用额度条改为显示剩余比例（Remaining/Limit），不再显示已用比例而与巨大的余额值冲突。零额度或余额缺测仍不绘制误导性进度。组策略、连接、账本、时间范围与完整身份信息均保留。额度调整仍以展开方式开始，继续使用表单校验和确认对话框；撤销仍独立展示，并保留撤销时是否关闭活动连接的选择。

本轮视觉对照：对象层级、目录项目、统计信息密度、账本定义列表、页签状态和调额展开区均与[1505 × 1045 概念稿](C:/Users/C1373/.codex/generated_images/01a169c1-06f3-7751-bd5e-04b1265c942d/exec-dd47673d-afed-43ca-b7c8-35b0539b4ab5.png)和相同原生宽度的[实际截图](../build/WebQa/CurrentReview/round2-accounts-concept-size.png)逐项检查。实际画面保留了稿中摘要行所承载的必要统计范围，但移除卡片背景与分隔；账号编辑仍折叠，危险操作独立靠下，避免把可直接改账本的控件误作普通读数。另查看了[1440px浅色账户页](../build/WebQa/CurrentReview/round2-accounts-1440.png)、[1280px桌面页](../build/WebQa/CurrentReview/round2-accounts-1280.png)、[深色状态](../build/WebQa/CurrentReview/round2-accounts-dark-1440.png)和[调额展开](../build/WebQa/CurrentReview/round2-accounts-adjustment-1440.png)。颜色、文字、焦点在浅深色页面保持同一套 Palette。没有改用户数据或任何操作API合同。

最新账户定向验证：1440、1280、390px 项目共18项通过，覆盖摘要范围、账户整行的读屏描述、过期/失败数据提示、账户目录关联错误、只显示真实可用比例、方向键切换调额类型及 Session 列表行距。新增账户主题 axe 桌面/手机和浅/深色 4项通过，零自动检测违规。类型检查通过，单测100/100，Palette4/4；本轮没有增加依赖。上轮仍有效的全11路由检查与会话/事件状态修复结果见前一节。当前开发预览运行在 http://127.0.0.1:5174；没有在 5173 上覆盖或重启其它服务。完整浏览器命令和此次源码指纹见[验证摘要](../build/WebQa/CurrentReview/round2-verification.json)及[逐文件清单](../build/WebQa/CurrentReview/round2-source-manifest.json)。本轮仍不包含生产构建或真实后端联调。


### 2026-10-24 账户页第三轮重构

用户反馈前一轮即使改了卡片与对齐，视觉仍像传统后台。本轮换掉首屏构图，而不是继续叠样式：四块白底摘要卡删除，账户状态作为无边框数字行保留其加载范围和错误文案。详情与目录连成整块白色工作区，撤去外层大圆角和投影。选中账户用名称、ID、用户组、Generation 和租约数组成标题身份；页签回归文字加短紫线。额度仍先显示实际余额及周期上限，实时上/下行速率与其并列，账本事实保持两列；进度条改为填充真实剩余额度比例，使99.9/100 GiB 对应近满的可用余额。

这轮对照 Magpie 色彩参考与此前生成的账户概念稿：[1505 × 1045 概念](C:/Users/C1373/.codex/generated_images/01a169c1-06f3-7751-bd5e-04b1265c942d/exec-dd47673d-afed-43ca-b7c8-35b0539b4ab5.png) 和 [实现截图](../build/WebQa/CurrentReview/round2-accounts-concept-size.png)。检查的五个主要对照点为账户名、用户组和状态是否一眼可读；目录是否保持连续对齐；选中标签是否清楚；余额、周期上限、单位与进度条是否指向同一口径；账本细项与危险操作是否各有位置。危险操作仍在独立页脚栏，调额仍折叠并要求完整表单及二次确认；这两项与概念示例的直接展示不同，按真实安全操作流保留。上行/下行和账本口径文字也仍在余额块下，免得丢失数据边界。

本轮同一页面实看了 [1440px浅色](../build/WebQa/CurrentReview/round2-accounts-1440.png)、[1280px桌面](../build/WebQa/CurrentReview/round2-accounts-1280.png)、[1440px深色](../build/WebQa/CurrentReview/round2-accounts-dark-1440.png) 与 [调额展开](../build/WebQa/CurrentReview/round2-accounts-adjustment-1440.png)。账户功能回归 18/18 通过，包含额度缺测/零额度、余额显示真实可用比例、搜索范围、对象身份、连接表和方向键单选；账户桌面/手机浅深主题 Axe 测试4/4通过。TypeScript检查、单测100/100、Palette4/4和 git diff --check 通过。新增规则使用端口5174的本机开发预览，端口5173原先已无监听。依赖未添加。逐文件指纹与可复核测试结果见[源码清单](../build/WebQa/CurrentReview/round2-source-manifest.json)和[验证摘要](../build/WebQa/CurrentReview/round2-verification.json)。


本次第二轮的账户详情和摘要布局为最终版本：1440px标题下改成无边界统计读数行、搜索目录与对象详情连续铺开；通过见[1440px](../build/WebQa/CurrentReview/round2-accounts-1440.png)、[1280px](../build/WebQa/CurrentReview/round2-accounts-1280.png)、[深色](../build/WebQa/CurrentReview/round2-accounts-dark-1440.png)和[调额表单](../build/WebQa/CurrentReview/round2-accounts-adjustment-1440.png)。测试结果18/18通过，账户 axe 浅深色和双视口4/4通过；TypeScript、100项单测、4项 Palette 与 diff check 均通过。逐文件基线见[源码清单](../build/WebQa/CurrentReview/round2-source-manifest.json)，可复核机器报告见[验证摘要](../build/WebQa/CurrentReview/round2-verification.json)。临时Vite服务端口5174保持打开供预览，本次未触碰5173；不包括生产构建或后端联调。


真实实例边界核查：Web 的 live 数据源通过 Vite 代理到 127.0.0.1:9090。查询本机监听与 Prism.exe 进程均未发现服务；只读 GET /Operations/Bootstrap 经现有预览代理返回 HTTP 502，未读取或显示任何凭据。用户选择继续用演示数据，因此本轮页面数值仍明确来自 source=demo，不作为真实运行数据。开发预览服务在127.0.0.1:5174供用户查看，不重启或占用原来没有监听的5173。


### 2026-10-24 生产数据所有者复核

本轮先沿 C++ 的状态所有者、持久化所有者和 snapshot 构造一路追到 Web decoder、页面与 Demo source；Bootstrap/route 只用来确认管理投影边界，没有把字段声明当作运行值。生产实现的核对点如下：

| 区域 | 项目内数据所有者 | 页面必须保留的范围 |
| --- | --- | --- |
| 概览 | `OperationsManagementQueries.cpp::MakeOverview` 组合活动 Generation、Listener、Process、QUIC registry 与 `Traffic` | TCP 当前连接、可选 QUIC、明确未知的 UDP、实际采样间隔和相邻计数差。生产 Overview 已携带有界 `History`；本轮改为缺少 `history.read` 时消费这份快照，标题显示样本数、计数差换算和间隔。 |
| 入口 | `OperationsManagementQueries.cpp::MakeIngresses` 组合配置、Listener 绑定与运行健康 | 配置地址与真实绑定地址分开；UDP 活动数未知时不显示为零。配置未提供的 `Reason`/`StateSince` 不当作真实诊断。 |
| 协议 | `MakeProtocolSnapshots` 读取活动 Generation 的协议/绑定，再关联 Listener 和 `Traffic` | 当前生产行代表配置协议类型及绑定；活动 TCP Session 可关联；QUIC 活动数/流量不可用。没有生产协议实例目录或每协议历史查询。 |
| 资源 | `PopulateMemorySnapshot` 读取 Process、PMR、Worker allocator、BytePool | RSS、PMR 和 BytePool 保留各自 owner 与覆盖范围；是快照/累计计数，不拼成假的历史曲线。 |
| Worker | `OperationsSnapshotQueries.cpp::MakeOperationsWorkers` 读取 `Process::Snapshot()` | 队列、任务、派发和命令计数来自运行时；`Worker <id>` 是前端名称，`LoadPercent` 没有生产测量字段，显示未知。 |
| Session | `MakeOperationsSessions` 读取 `Listener::Registry()` | 列表是当前活动 TCP Session，不是已关闭会话档案；Trace、Streams、Tasks 通过独立 owner 查询，Trace 保留丢失区间。 |
| 账户 | `MakeOperationsAccounts` 读取活动 Generation 的 Account Store、Admission publication 和 `Statistics::Scope::Account` | 当前投影是 ID、Generation、标签、组、撤销状态、根连接租约和累计流量。活动子流、实时账户速率、有效策略、来源和 `AccountKey` 不在这个 C++ snapshot 中。 |
| 用户组 | 活动 Generation 的 AccountGroups 配置为目录，账户 snapshot 供计数与流量聚合 | 成员范围跟随当前已加载账户页；不能把已载入成员数描述成永久完整目录，也没有用户组历史接口。 |
| 事件 | `RuntimeState::Events` 的 `EventRing` 有界保存并报告丢弃/覆盖范围 | 这是运行中保留窗口，不是持久审计归档；搜索和筛选只覆盖可读取范围。 |
| 操作 | `MakeOperations` 由事件环内 operation ID 对受理与终态事件聚合 | 结果只能确认仍留在事件环内的操作，不包装成持久操作账本。 |
| 配置 | 活动 `ConfigurationGeneration` 序列化当前公开配置和 `SecretRef` | 当前代次快照不是配置历史；秘密值不应从界面或日志泄露。 |

配额是需要区分的另一条 owner 链：`StorageLifecycle` 把 `SqliteUsagePersistence` 接到账户 runtime；SQLite owner executor 中的 `UsageLedger` 执行读、预约、结算和调整。相关持久化与预算行为有 C++ 测试源码覆盖。可是当前 Operations bootstrap 能力和路由没有 `accounts.usage.read`/`accounts.usage.adjust`、策略读写、`history.read` 或 `search.read`。`LiveAdminDataSource` 预备了部分客户端方法，不等于后端已提供合同。额度 UI 的数值由 `DemoAdminDataSource` 的示例账本支持；Live 模式按能力门控，不能把 Demo 的余额/策略/速率字段报告成现网字段。

本轮的两处数据呈现修改都沿用了这些 owner 边界：账户详情新增账户维度累计上/下行统计，并明确与周期账本已结算量分开；概览在生产实例未公告 `history.read` 时，改用已随 `/Overview` 返回的有界样本画速率图，不额外请求缺失路由。历史样本少于两个时显示样本不足，不补零或合成曲线。页面截图和定向测试使用真实接口形状的浏览器 mock 或明确的 `source=demo`，没有接入在线 Prism 实例。

本轮逐文件清单与测试报告见[生产来源复核清单](../build/WebQa/CurrentReview/source-owner-audit-manifest.json)和[验证记录](../build/WebQa/CurrentReview/source-owner-audit-verification.json)。实看截图：[账户累计统计与账本](../build/WebQa/CurrentReview/account-traffic-1440.png)、[Overview 有界流量样本回退](../build/WebQa/CurrentReview/live-overview-bounded-history-1440.png)。其中账户使用 Demo 样例；Overview 使用与 live decoder 对齐的 mock，不是真实实例值。

### 2026-10-24 信息密度与 Trace 口径收口

这轮直接沿 C++ 责任所有者核对页面可用信息：`PolicyConfiguration::CompilePolicy` 编译账户/用户组策略，`RuntimeRegistry` 把预算与 `UsagePersistence` 接到账户 runtime，`StorageLifecycle` 再接 SQLite 额度账本；可对照 [UsageModels.hpp](../Include/Prism/Account/UsageModels.hpp)、[RuntimeRegistry.cpp](../Src/Prism/Account/RuntimeRegistry.cpp) 与 [StorageLifecycle.hpp](../Src/Prism/Application/StorageLifecycle.hpp)。但 [OperationsSnapshotQueries.cpp](../Src/Prism/Application/OperationsSnapshotQueries.cpp) 的账户快照仍只发布身份、Generation、标签、分组、撤销、根连接租约和累计流量，未发布 `AccountKey`、有效策略、子流或实时账户速率；当前管理投影也没有开放账户额度查询能力。因此 Live 页面不把 Demo 账本/策略/速率当作生产值，Live 模式保留明确的未提供状态。复核时对 `127.0.0.1:9090/Operations/Bootstrap` 发起无凭据只读 GET，连接被拒绝；页面继续使用用户指定的演示数据。

- `/accounts` 的范围统计成为一条分隔数据带；当前关联 Session 移到余额和速率之后，首屏显示五列记录：Session/协议、状态/Worker、任务/开始时间、来源/目标、累计上下行。完整连接表仍保留所有详细字段。
- `/protocols` 默认只显示生产实现有依据的协议类型数据：绑定数、活动 TCP Session、累计上下行与覆盖口径。生产实现没有协议实例目录或协议历史查询，Live 页不会凭可选 Web 字段显示假的实例/趋势标签。
- Session Trace 的 [`elapsed_ns`](../Src/Prism/Runtime/SessionTraceRing.cpp) 是从 TCP 接收到事件的相对偏移；`OperationsManagementQueries.cpp` 明确不填阶段持续时间。折叠行现在显示“自 TCP 接入”偏移，同时保留“耗时未提供”；展开内容显示事件序号与有值时的父任务 ID，没有把偏移误作耗时。
- 事件窗口来自运行时有界 `EventRing`；操作状态由仍留在该事件环内的 operation ID 聚合，继续明确保留窗口范围，不包装成永久审计历史。

整体视觉把导航轨、白色数据工作区和浅灰紫画布分开，指标保留为一条分隔数据带，主要表格/图表恢复明确的面板边界。全部 11 个桌面路由均在 1440×900 实际截图并检查页面错误、控制台错误与请求失败，三项均为空。最终截图保存在 `build/WebQa/CurrentReview/redesign-v8-*-1440.png`；重点截图：[账户与首屏关联连接](../build/WebQa/CurrentReview/redesign-v8-accounts-1440.png)、[Session 阶段偏移与耗时状态](../build/WebQa/CurrentReview/redesign-v8-sessions-1440.png)、[协议类型运行表](../build/WebQa/CurrentReview/redesign-v8-protocols-1440.png)。

最终验证：`npm run check` 通过，`npm test` 100/100，`npm run check:palette` 4/4；全量 `edge-1440` 与 `edge-390` E2E 为 182 通过、4 个按视口条件跳过、0 失败；另有一轮 48/48 浅/深主题无障碍检查通过。未运行生产构建；没有 Prism 在 9090 端口提供真实 Operations 数据，截图均为 `source=demo`，开发预览由本轮启动并保持在 5174。

### 2026-10-24 高对比控制台重构

用户指出前一轮仍像原来的通用后台。这轮直接改变可见骨架：所有路由切换成午夜蓝导航轨、选中项使用蓝紫状态色；概览、账户、入口、Worker、事件和操作页的跨页摘要统一成为深色数据带，主分析面仍保持浅色，图表与明细不被整页暗背景吞没。深色导航文字和数据带状态色有独立 Palette token，并在 Palette 测试中分别校验对比度。

这轮在 1440×900 重新打开并截图全部 11 个路由；`redesign-v10-<page>-1440.png` 为当前统一截图。实际检查 Overview 流量单位、账户 Session 列和深色指标带，浏览器脚本错误、控制台错误、失败请求均为 0。`127.0.0.1:9090/Operations/Bootstrap` 当前仍连接被拒绝，页面继续使用 `source=demo`，没有把演示数值写成实时状态。

回归结果：类型检查通过，单测 100/100，Palette 对比度检查 4/4；edge-1440 与 edge-390 全量浏览器套件为 182 通过、4 个按视口条件跳过、0 失败。未执行生产构建。Vite 开发预览保持在 [127.0.0.1:5174](http://127.0.0.1:5174/accounts?source=demo)。

### 2026-10-24 浅色版回正

用户明确不接受默认黑色导航与暗色指标带后，已将默认主题恢复为浅色。导航轨改为浅灰紫，选中项使用更清楚的淡紫焦点；运行指标带使用浅紫表面和深色读数，分析表格、图表与白色工作面保持浅色。深色主题仍只是页面手动切换选项，不作为默认预览。

重新截图全部 11 个路由到 `build/WebQa/CurrentReview/redesign-v12-*-1440.png`；逐页检查没有页面错误、控制台错误或失败请求。重新验收后 `npm run check` 通过、`npm test` 100/100、`npm run check:palette` 4/4；`edge-1440` 与 `edge-390` 全量 E2E 为 182 通过、4 个按视口预期跳过、0 失败。没有运行生产构建；本地预览继续用演示数据。

### 2026-12-03 五页操作流程重排

同一工作台使用灰白浅色和石墨深色。图表、选中、焦点与状态沿用 Palette 语义。1440 × 1000 的 Edge 实图使用 `source=demo`，两个主题使用同一组示例。配置截图显示未提交的 SessionTimeout 草稿，资源页读取三次演示快照，事件页展开 611 号记录。

| 页面 | 本次工作顺序 | 浅色 | 深色 |
| --- | --- | --- | --- |
| 连接 | 固定检索与流量排序，随后查看端点清单与可点选协议分布。选择后打开全宽连接路径，返回保留筛选。 | [清单](../build/PrismWorkflowDesign-20261203-113535-50ae3716bab44259b5966d11ebe8ea91/Screenshots/sessions-light.png) · [详情](../build/PrismWorkflowDesign-20261203-113535-50ae3716bab44259b5966d11ebe8ea91/Screenshots/session-detail-light.png) | [清单](../build/PrismWorkflowDesign-20261203-113535-50ae3716bab44259b5966d11ebe8ea91/Screenshots/sessions-dark.png) · [详情](../build/PrismWorkflowDesign-20261203-113535-50ae3716bab44259b5966d11ebe8ea91/Screenshots/session-detail-dark.png) |
| 事件 | 组合筛选后查看时间分布与记录。单行展开详情，缺口与保留范围随日志出现。 | [实图](../build/PrismWorkflowDesign-20261203-113535-50ae3716bab44259b5966d11ebe8ea91/Screenshots/events-light.png) | [实图](../build/PrismWorkflowDesign-20261203-113535-50ae3716bab44259b5966d11ebe8ea91/Screenshots/events-dark.png) |
| 账户 | 目录内搜索和筛选。选中账户后先看流量、额度和当前活动，再去账本或关联连接。 | [实图](../build/PrismWorkflowDesign-20261203-113535-50ae3716bab44259b5966d11ebe8ea91/Screenshots/accounts-light.png) | [实图](../build/PrismWorkflowDesign-20261203-113535-50ae3716bab44259b5966d11ebe8ea91/Screenshots/accounts-dark.png) |
| 配置 | 在同一工作区编辑、比较准确字段值、校验和应用。发布检查器显示当前基线和执行阶段。 | [实图](../build/PrismWorkflowDesign-20261203-113535-50ae3716bab44259b5966d11ebe8ea91/Screenshots/configuration-light.png) | [实图](../build/PrismWorkflowDesign-20261203-113535-50ae3716bab44259b5966d11ebe8ea91/Screenshots/configuration-dark.png) |
| 资源 | 同帧快照接实际采样图，按所需指标切换。延迟、观测质量、线程分配和字节池容量随后。 | [实图](../build/PrismWorkflowDesign-20261203-113535-50ae3716bab44259b5966d11ebe8ea91/Screenshots/resources-light.png) | [实图](../build/PrismWorkflowDesign-20261203-113535-50ae3716bab44259b5966d11ebe8ea91/Screenshots/resources-dark.png) |

逐页参考依据见 [设计合同](DESIGN.md#设计来源)。实际浏览器截图已检查桌面与 390px 手机的页头、控件、表格、编辑器及图轴。五页截图脚本在两种主题下均检测到零整页横向溢出、零浏览器脚本和控制台错误。采集信息见 [截图记录](../build/PrismWorkflowDesign-20261203-113535-50ae3716bab44259b5966d11ebe8ea91/Screenshots/Capture.json)。

#### 验证

- 源码为 `d26a21493886` 及当前工作树。 `npm run check`、`npm test` 的 115 项、`npm run check:palette` 的 6 项、`git diff --check` 均通过。 `npm ls --depth=0` 通过，`npm audit --audit-level=high` 记录 4 个中等严重度条目，高危和严重条目为零。
- Edge 158.0.4370.45 的 `edge-1440` 和 `edge-390` 共通过 336 项，2 项按视口条件跳过，失败和不稳定项均为零。同时验证了 767/768、1023/1024、1279/1280 断点。768、1280、1920、2265 四档附加布局检查共 16 项通过。
- 58 次 axe 扫描的自动检出违规为零。手工对照表格、图轴和两种主题实图。编辑器实际显示层的字段颜色、数值和行号对比度均超过 4.5:1，双轴滚动保持对齐，强制配色模式使用原生文字。16px 的侧栏边缘提供与 28×32px 顶栏按钮相同的操作，弹窗和抽屉的键盘限制与返回焦点由交互测试验证。自动工具未裁定项随 [验证记录](../build/PrismWorkflowDesign-20261203-113535-50ae3716bab44259b5966d11ebe8ea91/Screenshots/Verification.json) 保留。
- 验收范围为本机开发预览、演示及模拟的 Operations 接口。生产资源构建、真实实例联调及生产性能仍待独立验收。

#### 产物与清理

- 最终报告为本文本节。
- [保留证据](../build/PrismWorkflowDesign-20261203-113535-50ae3716bab44259b5966d11ebe8ea91/Screenshots/Capture.json) 共 14 个文件，2.58 MiB，包含 12 张桌面实图及截图和验证记录。
- 本轮预览按进程身份结束。32 项临时脚本、测试输出、过程截图、日志及缓存通过 DryRun 后清理。
- 本轮暂存目录仅保留证据。

### 2026-12-03 图标与操作入口调整

工作台贴边展开，导航和快速跳转使用同一组页面图标。取消行尾重复箭头和成排下拉框后，入口的名称、选中和键盘焦点各自可辨。保留灰白浅色和石墨灰深色。

| 页面 | 实测交互 | 浅色 | 深色 |
| --- | --- | --- | --- |
| 连接 | 固定工具栏打开筛选浮层，选中条件后可单项清除。排序使用独立菜单。 | [筛选](../build/PrismInteraction-20261203-122432-fc3eb5ecd75d434e90d158286c964995/Screenshots/sessions-light.png) · [结果](../build/PrismInteraction-20261203-122432-fc3eb5ecd75d434e90d158286c964995/Screenshots/sessions-filtered-light.png) | [筛选](../build/PrismInteraction-20261203-122432-fc3eb5ecd75d434e90d158286c964995/Screenshots/sessions-dark.png) · [结果](../build/PrismInteraction-20261203-122432-fc3eb5ecd75d434e90d158286c964995/Screenshots/sessions-filtered-dark.png) |
| 事件 | 原位打开消息详情，继续浏览同一份记录。按资源检索在工具栏下展开。 | [实图](../build/PrismInteraction-20261203-122432-fc3eb5ecd75d434e90d158286c964995/Screenshots/events-light.png) | [实图](../build/PrismInteraction-20261203-122432-fc3eb5ecd75d434e90d158286c964995/Screenshots/events-dark.png) |
| 账户 | 目录明确标出选中项，额度和会话使用文字入口，撤销收进管理菜单并保留确认。 | [实图](../build/PrismInteraction-20261203-122432-fc3eb5ecd75d434e90d158286c964995/Screenshots/accounts-light.png) | [实图](../build/PrismInteraction-20261203-122432-fc3eb5ecd75d434e90d158286c964995/Screenshots/accounts-dark.png) |
| 配置 | 编辑和差异使用独立视图。发布检查显示当前可执行的步骤。 | [编辑](../build/PrismInteraction-20261203-122432-fc3eb5ecd75d434e90d158286c964995/Screenshots/configuration-light.png) · [差异](../build/PrismInteraction-20261203-122432-fc3eb5ecd75d434e90d158286c964995/Screenshots/configuration-review-light.png) | [编辑](../build/PrismInteraction-20261203-122432-fc3eb5ecd75d434e90d158286c964995/Screenshots/configuration-dark.png) · [差异](../build/PrismInteraction-20261203-122432-fc3eb5ecd75d434e90d158286c964995/Screenshots/configuration-review-dark.png) |
| 资源 | 选择实际采样点后，保留采样时间并在曲线上对应标记，切换指标后仍可核对同一时刻。 | [实图](../build/PrismInteraction-20261203-122432-fc3eb5ecd75d434e90d158286c964995/Screenshots/resources-light.png) | [实图](../build/PrismInteraction-20261203-122432-fc3eb5ecd75d434e90d158286c964995/Screenshots/resources-dark.png) |

截图来自 Edge 本地预览的演示模式，桌面为 1440 × 1000。配置示例保留一项未应用的草稿变更，资源页标出三次采样中的较早时刻。 [截图记录](../build/PrismInteraction-20261203-122432-fc3eb5ecd75d434e90d158286c964995/Screenshots/Capture.json)

#### 验证

- TypeScript、115 项 Node 测试、6 项 Palette 和 `git diff --check` 通过。修正了重命名后对 Radix 下拉菜单导出的引用。依赖树可解析，高危审计门槛通过，同时报告 4 项中等严重级别条目。
- Edge 桌面和手机全量首轮通过 334 项。4 个账户断点用例使用了变动的名称，调整后在 32 项涉及账户、连接、采样点和键盘的检查中复测通过。末次再检查快速跳转和移动端筛选贴边问题，10 项通过。合并重跑结果为 338 项通过、2 项按视口跳过。四个额外桌面与中间宽度的布局检查 16 项通过。 [验证记录](../build/PrismInteraction-20261203-122432-fc3eb5ecd75d434e90d158286c964995/Screenshots/Verification.json)
- 浏览器验证了筛选项清除、弹层关后回焦、事件消息展开、撤销确认的取消焦点、草稿切换后保持准确文本和资源图随采样点定位。62 次 axe 扫描未自动检出违规，未裁定项随验证记录保留。手工核对了 390px 和桌面的浅深主题，以及样本标记、编辑器和弹层的实际位置。
- 本次验收范围为本地演示和模拟接口。生产资源构建、真实实例联调与生产性能仍待独立验收。

#### 产物与清理

- 本节是本轮最终记录。[保留证据](../build/PrismInteraction-20261203-122432-fc3eb5ecd75d434e90d158286c964995/Screenshots/Capture.json) 含 14 张桌面实图和 2 份核对记录，共 2.22 MiB。
- 按进程身份结束本地预览。44 项本轮预览辅助脚本、浏览器测试输出、过程截图、日志及缓存经 DryRun 后清理。
- 本轮暂存目录仅保留证据。

## 2026-12-03 · 横向导航与数据工作台

对照 Magpie Usage 的筛选、连续读数、数据图例和记录顺序。Prism 将常用工作区放进横向顶栏，其余入口归入「更多」，手机使用分组抽屉。桌面使用居中的 1280px 外框和独立的工具栏控件。浅色采用灰白画布，深色用炭灰分层，上下行和事件级别用不同颜色标明。 [Magpie Usage 源码](https://github.com/yetone/magpie/blob/5741a3022dc09f7509be0e6f1c438991732250bb/internal/gui/assets/plugins/usage/page.js)

下表来自 Microsoft Edge 158.0.4370.45 的 1440 × 960 桌面和 390 × 844 手机视口，数据来源为 Prism 演示实例。配置截图展示 WorkerCount 的一项未应用变更。 [截图记录](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/Capture.json)

| 页面 | 工作顺序 | 桌面 | 手机 |
| --- | --- | --- | --- |
| 概览 | 接入状态、即时读数、区间峰值和运行明细 | [浅色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/overview-light.png) · [深色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/overview-dark.png) | [浅色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/overview-mobile-light.png) · [深色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/overview-mobile-dark.png) |
| 连接 | 固定工具栏、快照、全宽清单和可点选的传输排行 | [浅色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/sessions-light.png) · [深色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/sessions-dark.png) | [浅色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/sessions-mobile-light.png) · [深色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/sessions-mobile-dark.png) |
| 事件 | 检索、时间与级别分布、原位展开的记录 | [浅色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/events-light.png) · [深色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/events-dark.png) | [浅色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/events-mobile-light.png) · [深色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/events-mobile-dark.png) |
| 账户 | 范围摘要、目录、累计流量、周期额度和关联会话 | [浅色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/accounts-light.png) · [深色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/accounts-dark.png) | [浅色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/accounts-mobile-light.png) · [深色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/accounts-mobile-dark.png) |
| 配置 | 字段目录、JSON 编辑、差异和发布检查 | [浅色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/configuration-light.png) · [深色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/configuration-dark.png) | [浅色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/configuration-mobile-light.png) · [深色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/configuration-mobile-dark.png) |
| 资源 | 同帧读数、采样曲线和对应数值、诊断和分配记录 | [浅色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/resources-light.png) · [深色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/resources-dark.png) | [浅色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/resources-mobile-light.png) · [深色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/resources-mobile-dark.png) |

补充实图包括连接筛选浮层（[浅色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/connections-filter-light.png) · [深色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/connections-filter-dark.png)）、连接路径与阶段（[浅色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/connection-detail-light.png) · [深色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/connection-detail-dark.png)）、配置差异（[浅色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/configuration-diff-light.png) · [深色](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/configuration-diff-dark.png)）和[手机导航抽屉](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/navigation-mobile-dark.png)。

### 核验

- 当前工作树以 `d26a2149` 为基础。`npm run check` 通过，`npm test` 115 项通过，`npm run check:palette` 6 项通过。`npm ls --depth=0` 通过。依赖审计通过 high 阈值，报告中保留 minimatch 及其上游的 4 条中等级条目。
- Edge 桌面与手机全套在收紧版面前记录 337 项通过、2 项按视口跳过、1 项失败。失败原因为连接路径和概览重复显示 Worker，清除重复读数后同一身份与焦点用例通过复测。
- 最后版面的桌面与手机复测通过 72 项，包含 11 个路由的浅深色、筛选、键盘、连接身份和配置。768、1280、1920、2265px 的 16 项补充布局检查通过。62 次 axe 扫描的自动检出违规为零，38 次含未自动裁定项，具体规则保留在验证记录中。
- 最终 31 张实图均核对视口尺寸，截图过程未记录整页横向溢出、浏览器脚本错误或失败请求。本轮验收在本机 Vite 预览完成；生产资源构建和真实实例联调待单独验收。 [验证记录](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/Verification.json)

### 产物与清理

- 最终报告为本节。
- 保留证据共 33 个文件、3.61 MiB，包含 31 张浏览器实图和两份核对记录。 [截图清单](../build/PrismMagpieStudy-20261203-130808-c37d4dce3c9243f7bee2160156a34347/Screenshots/Capture.json)
- 本轮预览进程均已退出。开发预览脚本、Vite 缓存、测试过程输出和草图按仓库清理入口移除。保留目录只有最终截图与核对记录。

## 2026-12-03 · 留白、字体与图表密度

Magpie Usage 将筛选靠在一起，以连续的读数区取代分散的指标卡。主图旁的图例同时显示数量与比例，细网格和较小的轴文字为数据让出空间。Prism 用 10px 主面板间距、灰阶导航与操作、20–24px 页面标题、14px 分区标题和 12px 标注落实这套阅读顺序。图表使用数据色，事件及操作结果使用状态色。 [Magpie 筛选样式](https://github.com/yetone/magpie/blob/5741a3022dc09f7509be0e6f1c438991732250bb/internal/gui/assets/app.css#L2092-L2102) · [Magpie 图表与图例](https://github.com/yetone/magpie/blob/5741a3022dc09f7509be0e6f1c438991732250bb/internal/gui/assets/app.css#L1770-L1842)

1440px 视口下，连接记录首行从上一轮实图中的 54px 降至约 44px，事件记录从约 73px 降至 52px。连接、事件和资源的图例约占图区宽度的 22%。账户把累计流量与周期额度放在同一工作面，配置把文件名、草稿状态和编辑动作合成一行。手机连接的四项快照压为一行，目录和已载入范围接在分析区下方。 [浏览器测量与截图记录](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/Capture.json)

| 页面 | 桌面 1440×960 | 手机 390×844 |
| --- | --- | --- |
| 连接 | [浅色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/sessions-light.png) · [深色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/sessions-dark.png) | [浅色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/sessions-mobile-light.png) · [深色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/sessions-mobile-dark.png) |
| 事件 | [浅色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/events-light.png) · [深色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/events-dark.png) | [浅色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/events-mobile-light.png) · [深色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/events-mobile-dark.png) |
| 账户 | [浅色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/accounts-light.png) · [深色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/accounts-dark.png) | [浅色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/accounts-mobile-light.png) · [深色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/accounts-mobile-dark.png) |
| 配置 | [浅色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/configuration-light.png) · [深色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/configuration-dark.png) | [浅色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/configuration-mobile-light.png) · [深色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/configuration-mobile-dark.png) |
| 资源 | [浅色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/resources-light.png) · [深色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/resources-dark.png) | [浅色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/resources-mobile-light.png) · [深色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/resources-mobile-dark.png) |

其他交互实图包括连接筛选（[浅色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/sessions-filter-light.png) · [深色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/sessions-filter-dark.png)）、连接路径和阶段（[浅色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/sessions-path-light.png) · [深色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/sessions-path-dark.png)）以及配置的字段差异（[浅色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/configuration-diff-light.png) · [深色](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/configuration-diff-dark.png)）。配置实图含一项未应用的演示草稿。

### 核验

- 在当前工作树执行 `npm run check`、`npm test`、`npm ls --depth=0` 和 `npm audit --audit-level=high`。115 项 Node 测试通过，其中 6 项为 Palette 检查。依赖审计在 high 阈值通过，保留 4 条中等级条目。
- Edge 桌面和手机重点场景 74 项通过。窄屏读数调整后复测 16 项，768、1280、1920 和 2265px 的补充检查 16 项，导航和连接的断点检查 12 项。70 次 axe 扫描未检出违规，42 次含未自动裁定项，其目标与原因已保存。 [验证记录](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/Verification.json)
- 26 张截图来自 Microsoft Edge 158.0.4370.45 和 Prism 演示模式。截图过程无浏览器脚本错误、请求失败或整页横向溢出。生产资源构建和真实实例联调待验收。

### 产物与清理

- 最终报告为本节，证据目录共 28 个文件、3.20 MiB，包含 26 张实际页面截图及两份核对记录。 [截图记录](../build/PrismVisualRhythm-20261203-154105-3e65a876d1694c97a90ad0ed20f79b07/Screenshots/Capture.json)
- 本轮预览已退出，9 个临时目录或文件经仓库清理入口移除，目录内仅保留截图和核对记录。

## 2026-12-04 · 左侧导航与 GitHub 配色

1024px 起，左侧栏分组显示 11 个工作区。搜索位于栏顶，实例和主题位于栏底。较窄视口从左侧打开同样的导航。连接筛选与事件检索在各自的页面内容上方。资源和其他时序图按可用宽度安排时间标签，紧邻的样本仍可精确选读。

浅色为灰白画布与白色面板，深色为墨黑画布与蓝灰面板。链接、主操作、焦点和选中采用交互蓝。分类图表和告警使用各自的语义色。 [Primer 颜色表](https://primer.style/product/primitives/color/) · [Primer Primitives 11.10.0](https://github.com/primer/primitives/tree/3f51f80ee9510974032917c9b8ac9586656c88bc)

下图由 Microsoft Edge 158.0.4370.45 从本地演示页面直接截取。配置显示一项未应用的 WorkerCount 草稿。资源页显示三个实采的演示快照与选中样本。 [截图记录](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/Capture.json)

| 页面 | 桌面 1440×900 | 手机 390×844 |
| --- | --- | --- |
| 运行概览 | [浅色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/overview-light.png) · [深色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/overview-dark.png) | [浅色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/overview-mobile-light.png) · [深色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/overview-mobile-dark.png) |
| 连接 | [浅色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/sessions-light.png) · [深色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/sessions-dark.png) | [浅色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/sessions-mobile-light.png) · [深色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/sessions-mobile-dark.png) |
| 事件 | [浅色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/events-light.png) · [深色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/events-dark.png) | [浅色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/events-mobile-light.png) · [深色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/events-mobile-dark.png) |
| 账户 | [浅色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/accounts-light.png) · [深色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/accounts-dark.png) | [浅色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/accounts-mobile-light.png) · [深色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/accounts-mobile-dark.png) |
| 配置 | [浅色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/configuration-light.png) · [深色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/configuration-dark.png) | [浅色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/configuration-mobile-light.png) · [深色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/configuration-mobile-dark.png) |
| 资源 | [浅色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/resources-light.png) · [深色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/resources-dark.png) | [浅色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/resources-mobile-light.png) · [深色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/resources-mobile-dark.png) |

连接筛选浮层 [浅色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/sessions-filter-light.png) · [深色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/sessions-filter-dark.png)。手机左侧抽屉 [浅色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/navigation-mobile-light.png) · [深色](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/navigation-mobile-dark.png)。

### 核验

- 当前工作树以 `d26a2149` 为基础。`npm run check`、`npm test` 116 项、`npm run check:palette` 6 项及 `git diff --check -- Web` 通过。依赖树完整，审计报告记录 4 项中等严重级别条目。
- Edge 1440px 和 390px 首轮通过 335 项，有 3 项失败，涉及工具栏定位断言及快捷键启动时序。修订相关断言与等待条件后，双视口专项复测 4 项通过。最终完整回归 338 项通过，2 项按视口条件跳过。另有 768、1280、1920 和 2265px 的 24 项布局检查在时间轴修正前通过。
- 62 次 axe 扫描的自动检出违规为零，其中 38 次含未自动裁定项。对照实图和对比度配对核对颜色，检查了搜索与抽屉的焦点限制，以及两种主题下连接筛选的弹层引用、关闭与回焦。截图过程记录整页横向溢出、时间标签重叠、脚本错误和失败请求均为零。
- 本轮验收使用本机 Vite、演示与模拟接口。生产资源构建、真实实例联调及生产性能待独立验收。 [验证记录](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/Verification.json)

### 产物与清理

- 最终报告为本节。
- [保留证据](../build/PrismPrimerSidebar-20261203-234431-49e6d75b03f4494fbef0a51cd3e6e06a/Screenshots/Capture.json) 共 30 个文件、3.47 MiB，包含 28 张实图和两份核对记录。
- 本轮两个预览已按进程身份结束，截图浏览器已关闭。36 项预览脚本、日志、缓存和浏览器临时产物通过 DryRun 后清理。
- 本轮暂存目录仅保留截图与核对记录。
