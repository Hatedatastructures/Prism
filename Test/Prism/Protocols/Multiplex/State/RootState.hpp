/**
 * @file RootState.hpp
 * @brief 真实 Mux Root 的测量与生命周期状态。
 */
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <string>
#include <TestSupport/Benchmark/Bench.hpp>
#include <TestSupport/Fixtures/Stream/MuxRoot.hpp>

#include "RootTrace.hpp"

namespace Prism::Testing::MuxRealRoot
{
    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;
    /** @brief Mux 根测试夹具命名空间别名。 */
    namespace RootFixture = Prism::Testing::MuxRoot;
    /** @brief 真实根场景使用的无载荷完成或取消信号类型。 */
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;
    /** @brief 声明矩阵 lane 共享的测量窗口类型。 */
    struct RealMeasureWindow;

    /** @brief 选择真实根场景使用的多路复用模式。 */
    enum class RealRootMode
    {
        /** @brief 使用 SMUX 模式。 */
        Smux,
        /** @brief 使用 YAMUX 模式。 */
        Yamux,
        /** @brief 使用 HTTP/2 MUX 模式。 */
        H2Mux,
    };

    /** @brief 记录真实根矩阵诊断阶段的可组合位标记。 */
    enum class RealDiagnosticStage : std::uint32_t
    {
        /** @brief 已记录连接阶段。 */
        Connect = 1U << 0U,
        /** @brief 已记录认证阶段。 */
        Authenticate = 1U << 1U,
        /** @brief 已记录流打开阶段。 */
        Open = 1U << 2U,
        /** @brief 已记录字面请求阶段。 */
        Literal = 1U << 3U,
        /** @brief 已记录测量就绪阶段。 */
        MeasureReady = 1U << 4U,
        /** @brief 已记录开始门送达阶段。 */
        MeasureGo = 1U << 5U,
        /** @brief 已记录传输完成阶段。 */
        TransferComplete = 1U << 6U,
        /** @brief 已记录根任务结束阶段。 */
        RootFinished = 1U << 7U,
        /** @brief 已记录根绑定排空阶段。 */
        Drained = 1U << 8U,
        /** @brief 已记录 lane 线程退出阶段。 */
        ThreadJoined = 1U << 9U,
        /** @brief 已记录根弱引用失效阶段。 */
        WeakExpired = 1U << 10U,
        /** @brief 已记录连接与流配额归零阶段。 */
        QuotaZero = 1U << 11U,
    };

    /** @brief 表示 lane 测量终态的一次性登记状态。 */
    enum class RealMeasureTerminal : std::uint8_t
    {
        /** @brief 尚未登记测量终态。 */
        Pending,
        /** @brief 已登记测量完成终态。 */
        Complete,
        /** @brief 已登记测量失败终态。 */
        Failed,
    };

    /** @brief 指定矩阵测试注入失败的位置。 */
    enum class RealMatrixFailurePoint : std::uint8_t
    {
        /** @brief 不注入失败。 */
        None,
        /** @brief 在测量就绪前注入失败。 */
        BeforeReady,
        /** @brief 在开始门处理期间注入失败。 */
        Start,
        /** @brief 在传输期间注入失败。 */
        Transfer,
        /** @brief 在结束门处理期间注入失败。 */
        End,
        /** @brief 在关闭期间注入失败。 */
        Close,
        /** @brief 在 lane 线程创建期间注入失败。 */
        ThreadCreation,
    };

    /** @brief 保存真实根会话测试的模式、资源和运行状态。 */
    struct RootState final
    {
        /**
         * @brief 创建指定模式的真实根测试状态和签名通道。
         * @param ModeValue 场景使用的多路复用模式。
         * @param ExecutorValue 夹具、peer 和信号使用的执行器。
         */
        explicit RootState(const RealRootMode ModeValue, Net::any_io_executor ExecutorValue)
            : Mode(ModeValue), Harness(std::make_shared<RootFixture::State>(ExecutorValue)),
              BackendDone(ExecutorValue, 1), RootDone(ExecutorValue, 1), MeasureGo(ExecutorValue, 1),
              MeasureEnd(ExecutorValue, 1), DrainStarted(ExecutorValue, 1)
        {
            Peer = std::make_shared<RootFixture::Peer>(ExecutorValue);
            Harness->Peers.push_back(Peer);
        }

        /** @brief 本场景使用的多路复用模式。 */
        RealRootMode Mode;
        /** @brief 承载根会话测试资源的共享夹具状态。 */
        std::shared_ptr<RootFixture::State> Harness;
        /** @brief 已加入夹具 peer 列表的共享对端。 */
        std::shared_ptr<RootFixture::Peer> Peer;
        /** @brief 后端场景任务结束时发送的完成信号。 */
        Signal BackendDone;
        /** @brief 根场景任务退出时发送的完成信号。 */
        Signal RootDone;
        /** @brief 允许 lane 开始测量的开始门信号。 */
        Signal MeasureGo;
        /** @brief 允许 lane 结束测量的结束门信号。 */
        Signal MeasureEnd;
        /** @brief 根绑定进入关闭与排空前的通知信号。 */
        Signal DrainStarted;
        /** @brief 当前场景测得的传输报告。 */
        Prism::BenchReport Report{};
        /** @brief 场景或线程收尾捕获的异常。 */
        std::exception_ptr Failure;
        /** @brief 与失败状态关联的诊断文本。 */
        std::string FailureMessage;
        /** @brief 后端从字面请求和测试负载读取的累计字节数。 */
        std::size_t BackendBytes{0};
        /** @brief 后端已读字节的 FNV-1a 哈希状态。 */
        std::uint64_t BackendHash{14695981039346656037ULL};
        /** @brief 测试预期的 FNV-1a 哈希值。 */
        std::uint64_t ExpectedHash{14695981039346656037ULL};
        /** @brief 后端字面请求是否通过现有校验。 */
        bool LiteralValid{false};
        /** @brief 根场景是否完成认证。 */
        bool Authenticated{false};
        /** @brief 后端是否以 EOF 完成尾部读取。 */
        bool BackendPeerClosed{false};
        /** @brief 客户端是否以 EOF 完成尾部读取。 */
        bool ClientPeerClosed{false};
        /** @brief 根任务主体是否正常返回。 */
        bool RootFinished{false};
        /** @brief 根绑定在关闭排空后是否已退休。 */
        bool Drained{false};
        /** @brief 夹具 peer 持有的根弱引用是否已失效。 */
        bool WeakExpired{false};
        /** @brief 活动连接数和活动流数是否同时归零。 */
        bool QuotaZero{false};
        /** @brief 测试出口初始化的拨号次数。 */
        std::size_t Dials{0};
        /** @brief 首轮结果检查时捕获的活动连接数。 */
        std::size_t FirstConnections{0};
        /** @brief 首轮结果检查时捕获的活动流数。 */
        std::size_t FirstStreams{0};
        /** @brief 采样窗口内普通分配调用计数。 */
        std::size_t OrdinaryCalls{0};
        /** @brief 采样窗口内普通分配请求字节数。 */
        std::size_t OrdinaryBytes{0};
        /** @brief 采样窗口内对齐分配调用计数。 */
        std::size_t AlignedCalls{0};
        /** @brief 采样窗口内对齐分配请求字节数。 */
        std::size_t AlignedBytes{0};
        /** @brief 矩阵 lane 共享的测量窗口；单体场景可为空。 */
        std::shared_ptr<RealMeasureWindow> Window;
        /** @brief 是否已登记 lane 的测量就绪或失败就绪。 */
        std::atomic<bool> ReadyClaimed{false};
        /** @brief 是否已成功登记 lane 的测量就绪。 */
        std::atomic<bool> MeasureReady{false};
        /** @brief lane 已登记的一次性测量终态。 */
        std::atomic<RealMeasureTerminal> MeasureTerminal{RealMeasureTerminal::Pending};
        /** @brief 场景完成回调是否已执行。 */
        std::atomic<bool> ScenarioCompleted{false};
        /** @brief lane 或场景执行是否已记录退出。 */
        std::atomic<bool> Exited{false};
        /** @brief 认证场景是否故意使用无效密码。 */
        bool InvalidPassword{false};
        /** @brief 是否启用分阶段诊断且跳过测量窗口采集。 */
        bool Diagnostic{false};
        /** @brief 当前诊断轮次。 */
        std::size_t DiagnosticRound{0};
        /** @brief 当前诊断 lane 的一基编号。 */
        std::size_t DiagnosticLane{0};
        /** @brief 已记录的诊断阶段位集合。 */
        std::atomic<std::uint32_t> DiagnosticStages{0};
        /** @brief 当前 lane 的可选低开销传输阶段追踪。 */
        RootTrace Trace;
        /** @brief 当前矩阵场景要注入的失败位置。 */
        RealMatrixFailurePoint FailurePoint{RealMatrixFailurePoint::None};
    };

} // namespace Prism::Testing::MuxRealRoot
