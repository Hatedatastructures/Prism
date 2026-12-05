# Prism 运维控制台

默认读取同源 `/Operations/*` 的 API v2。通过 `/?source=demo` 进入演示，数据源菜单持续显示当前模式。真实接口失败时继续显示真实来源及错误。`VITE_OPERATIONS_MODE=demo` 仅用于明确的开发或验收资源构建。

## 工作台交互

工作台提供 GitHub Primer 的浅色与深色。月亮和太阳切换按钮位于桌面左侧栏底部、手机顶栏右侧，刷新后记住主题。概览顶部显示接入状态、采样时间、观测缺口和四项当前读数。流量图可直接切换时间范围。下行实线与上行虚线保留缺测断点，图例支持用鼠标或键盘高亮曲线。实例身份和判定依据可以展开，近期告警与资源采样都有通往明细页的入口。

全站共用 Inter / Noto Sans SC 字体、搜索清除、键盘选择和成组表单字段。确认弹窗有安全初始焦点、提交进度与未决结果保护。逐页设计依据及浏览器实图见 [Review.md](Review.md)。

- **连接** 从顶部搜索，使用「筛选」组合协议与状态。在清单上方可点协议分布筛选，也可从传输排行打开连接。详情显示来源、处理线程、目标、阶段和关联子流，返回保留检索条件。
- **事件** 可同时按内容、级别和资源筛选，事件量随已载入范围变化。点击消息展开关联详情，打开「窗口状态」了解保留范围。
- **账户** 在目录内搜索或筛选。选中账户后先看累计流量、可用额度和活动连接，再按需打开周期账本与策略详情。撤销在「管理账户」内确认，关联查询失败会显示为待核实。
- **配置** 从字段目录跳到草稿中的原始位置，在「编辑草稿」和「查看差异」之间切换。校验与应用区显示当前可操作的步骤，校验绑定当前准确文本，提交后核对终态、代次与读回内容。
- **资源** 先读当前内存快照，再切换采样图的指标。拖动采样点控制可核对历史时刻的精确读数，再用「回到最新」继续追踪。下方可查看延迟、观测质量、线程分配和字节池容量。

桌面从左侧分组导航进入全部工作区。小于 1024px 时从左侧打开导航抽屉，关闭后焦点回到触发按钮。1280px 起账户、用户组和操作中心各用 288px 目录与详情并排，手机使用目录和详情切换。用户组成员先预览换组结果再显式保存。手机宽表提供局部滚动及溢出提示。全局搜索支持 `Ctrl+K` / `⌘K`。采样折线图支持方向键查看采样、`Enter` 固定读数和 `Escape` 清除读数。

在仓库根目录运行 `npm run dev --prefix Web` 可启动本机开发预览。在终端给出的地址后加上 `?source=demo` 可查看演示数据。

## 检查与浏览器测试

前端质量要求与验收边界以 [Quality.md](Quality.md) 为准；修改前先阅读 [AGENTS.md](AGENTS.md)。

- `npm run check`：TypeScript 严格检查。
- `npm test`：Node 原生行为测试，验证实际 wire 形状、64 位保真、配置往返、操作请求和统计口径。
- `npm run test:e2e -- --project=edge-2265`：对已经运行的服务执行浏览器验收；配置不会自行启停服务器。`PRISM_WEB_URL` 可指向专用验收实例。 直接调用 Playwright 时使用 `npx playwright test --config=pw.config.ts`。
- 六个固定视口为 2265×1244、1920×1080、1440×900、1280×800、768×1024、390×844，DPR=1。测试包含 Edge 与 Chromium 项目；运行前安装对应浏览器。结果写入仓库 `build/WebQa/`。
- 正式资源由 CMake 的 `PrismWeb` target 生成。构建遵守根 AGENTS 的同意、目录与时间线程要求。
- `npm run check:palette`：通过 PostCSS 验证主题色的唯一归属，并检查浅深主题的文字、图形和控件对比度；也包含在 `npm test` 内。
- `npm run test:a11y`：对已启动的服务执行桌面与手机 axe 扫描，包含浅深色主题和交互状态；完整结果保留在测试附件中，不能把工具的 `incomplete` 当成自动通过。
- `node scripts/PerfProbe.mjs`：测量三个页面的本机加载候选、位移总和、长任务数量和资源传输量，写入 `build/WebQa/preview-performance.json`；开发环境、单次实验室观察及真实用户 Web Vitals 分开报告。
- [Web Quality 工作流](../.github/workflows/web-quality.yml) 对前端改动单独检查类型、行为、颜色、依赖与生产预览。需要真实 CI 运行结果才能确认这条链路通过；它不替代 Prism 服务和 catalog 联调。

## 当前接线边界

Bootstrap 只接受 API v2。命令 token 只在 datasource 的私有内存中，不写 Query 缓存、URL、localStorage 或日志。每次 POST 使用幂等标识和启动 incarnation；无正文的 Drain/Revoke/Cancel/Reset 不发送空 JSON。Reload 使用编辑时固定的 `base_generation`，保留原始 JSON 整数 token。

正式部署使用管理端同源资源。开发代理仅在请求 Origin 与实际本机 Host 同源、且目标为固定 loopback HTTP 后端时映射 Origin；外部来源、畸形 Origin、带凭据来源与任意远端目标不会被提升为可信请求。此校验由 `scripts/ProxyTrust.ts` 和对应行为测试覆盖，不放宽 C++ 管理端安全校验。HTTP 请求形状和代理检查由确定性测试验证，不能据此声称生产后端操作已经联调。

当前后端仍在独立任务中修改。前端只使用 Bootstrap 公布的能力：`history.read`、`accounts.usage.read`、`accounts.usage.adjust`、`search.read`、`accounts.policy.write` 等未提供时明确说明不可用。未公布 `<collection>.filter` 时，搜索/状态仅筛选已载入记录，不发送被后端忽略或拒绝的参数。Events 的 process/generation 筛选同样受能力约束，并在已载入窗口核对身份。

旧账户 `active_sessions` 当前表示根连接租约，页面据此标记；独立活动 Session 数不可从这一字段推导。旧协议记录可能共享类型计数，页面标记共享覆盖；新增 `kind=type/instance` 后按类型行计算分布，不能把实例数据重复相加。

可靠额度执行、30 天持久历史、所有协议预算覆盖、持久操作幂等与动态健康，需要后端正式装配并分别验收。前端能力面板和演示夹具不能替代这些验收。
