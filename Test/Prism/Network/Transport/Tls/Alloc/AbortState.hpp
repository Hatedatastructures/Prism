/** @file AbortState.hpp @brief TLS 写入取消场景的模式与共享状态。 */
#pragma once

#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Network/Transport/TlsStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/channel.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <string>

#include "../../Adapter/CancelSock.hpp"
#include "../Session/TlsData.hpp"
#include "../Session/TlsFixture.hpp"

namespace
{
    namespace Cost = Prism::Test::TlsFixture;
    /** @brief 测试会话使用的串行执行器类型。 */
    using Strand = Net::strand<Net::any_io_executor>;

    /** @brief 指定 TLS 写入正常完成或取消的场景。 */
    enum class ProbeCase
    {
        /** @brief 不主动取消，让写入正常结束。 */
        Normal,
        /** @brief 对端收到前缀且底层回调被拦住后取消。 */
        CancelAfterPrefix,
        /** @brief 写入启动前发送取消。 */
        CancelBeforeLaunch
    };

    /** @brief 指定 TLS 写入使用完整写或部分写模式。 */
    enum class WriteMode
    {
        /** @brief 使用默认的完整写模式。 */
        Full,
        /** @brief 启用 TLS 部分写模式。 */
        Partial
    };

    /** @brief 保存服务端调整写模式前后及对端的 TLS 模式。 */
    struct ModeObservation final
    {
        /** @brief 服务端调整写模式前的模式位。 */
        std::uint32_t Before{0};
        /** @brief 服务端调整写模式后的模式位。 */
        std::uint32_t After{0};
        /** @brief 对端 TLS 的模式位。 */
        std::uint32_t Peer{0};
    };

    /** @brief 协调 TLS 写取消场景及端点排空。 */
    struct AbortState final : std::enable_shared_from_this<AbortState>
    {
        /**
         * @brief 创建回环端点、写入门和 TLS 流。
         * @param ModeValue 本次测试选用的写模式。
         */
        explicit AbortState(WriteMode ModeValue);

        /** @brief 启动场景截止计时器。 */
        auto StartDeadline()
            -> void;

        /**
         * @brief 截止时取消写入并请求关闭两端。
         * @param Error 计时器结果；取消的计时器不触发超时处理。
         */
        auto Timeout(boost::system::error_code Error)
            -> void;

        /** @brief 绑定取消槽并发起服务端 TLS 写入。 */
        auto StartWrite()
            -> void;

        /**
         * @brief 记录上层写入回调的结果和执行位置。
         * @param Error 写入完成时的原生错误。
         * @param Bytes 写入完成时报告的字节数。
         */
        auto WriteCompleted(boost::system::error_code Error, std::size_t Bytes)
            -> void;

        /** @brief 标记上层写回调已返回，并通知等待方。 */
        auto WriteReturned()
            -> void;

        /** @brief 至多一次请求关闭服务端写入门并记录结果。 */
        auto CloseServer() noexcept
            -> void;

        /** @brief 至多一次请求关闭对端载体并记录结果。 */
        auto ClosePeer() noexcept
            -> void;

        /**
         * @brief 检查关闭回执、活动退休及写回调退出。
         * @return 所有收尾条件满足时返回 true，否则返回 false。
         */
        [[nodiscard]] auto SafelyDrained() const noexcept
            -> bool;

        /** @brief 驱动测试场景的事件循环。 */
        Net::io_context Io;
        /** @brief 串行执行测试端点操作的执行域。 */
        Strand Worker;
        /** @brief 服务端与客户端共用的 TLS 配置。 */
        Cost::TlsContexts Contexts;
        /** @brief 服务端底层 TCP 载体。 */
        std::shared_ptr<Prism::Transport::Reliable> ServerLeaf;
        /** @brief 可拦住服务端底层写完成的测试门。 */
        std::shared_ptr<GatedSocket> Gate;
        /** @brief 对端底层 TCP 载体。 */
        std::shared_ptr<Prism::Transport::Reliable> PeerLeaf;
        /** @brief 通过写入门发送数据的服务端 TLS 流。 */
        std::shared_ptr<Prism::Transport::TlsStream> Server;
        /** @brief 接收服务端数据的对端 TLS 流。 */
        std::shared_ptr<Prism::Transport::TlsStream> Peer;
        /** @brief 通知等待方上层写回调已返回的通道。 */
        Net::experimental::channel<void(boost::system::error_code)> Returned;
        /** @brief 限制场景执行时间的计时器。 */
        Net::steady_timer Deadline;
        /** @brief 向服务端写操作发送取消的信号。 */
        Net::cancellation_signal Cancellation;
        /** @brief 本次使用的 TLS 写模式。 */
        const WriteMode Mode;
        /** @brief 待发送并用于核对的明文。 */
        const std::array<std::byte, PayloadBytes> Payload = MakePayload();
        /** @brief 对端接收明文的缓冲。 */
        std::array<std::byte, PayloadBytes> Received{};
        /** @brief 服务端写入门的关闭请求结果。 */
        std::optional<Prism::IoTransport::ControlResult> ServerClose;
        /** @brief 对端载体的关闭请求结果。 */
        std::optional<Prism::IoTransport::ControlResult> PeerClose;
        /** @brief 写入门的关闭派发回执。 */
        std::optional<Prism::IoTransport::ControlResult> GateDispatch;
        /** @brief 服务端底层载体的关闭派发回执。 */
        std::optional<Prism::IoTransport::ControlResult> ServerLeafDispatch;
        /** @brief 对端载体的关闭派发回执。 */
        std::optional<Prism::IoTransport::ControlResult> PeerDispatch;
        /** @brief 服务端 TLS 活动排空结果。 */
        std::optional<Prism::IoTransport::ControlResult> ServerTlsDrain;
        /** @brief 对端 TLS 活动排空结果。 */
        std::optional<Prism::IoTransport::ControlResult> PeerTlsDrain;
        /** @brief 写入门活动排空结果。 */
        std::optional<Prism::IoTransport::ControlResult> GateDrain;
        /** @brief 服务端底层载体活动排空结果。 */
        std::optional<Prism::IoTransport::ControlResult> ServerLeafDrain;
        /** @brief 对端底层载体活动排空结果。 */
        std::optional<Prism::IoTransport::ControlResult> PeerDrain;
        /** @brief 提交或运行测试业务时的异常。 */
        std::exception_ptr BusinessError;
        /** @brief 请求关闭端点时的清理异常。 */
        std::exception_ptr CleanupError;
        /** @brief 写入完成回调或通知等待方时的异常。 */
        std::exception_ptr CallbackError;
        /** @brief 超时取消和唤醒过程中的异常。 */
        std::exception_ptr TimeoutError;
        /** @brief 场景协程交付的异常。 */
        std::exception_ptr ScenarioError;
        /** @brief 测试驱动启动或运行事件循环时记录的异常。 */
        std::exception_ptr DriverError;
        /** @brief 取消截止计时器时记录的异常。 */
        std::exception_ptr DeadlineCancelError;
        /** @brief 服务端写入完成时的原生错误。 */
        boost::system::error_code WriteError;
        /** @brief 对端读取时的原生错误。 */
        boost::system::error_code PeerError;
        /** @brief 被测试门暂存的底层写入结果。 */
        Prism::IoResult HeldResult{};
        /** @brief 服务端实际协商的加密套件。 */
        std::string Cipher;
        /** @brief 对端实际协商的加密套件。 */
        std::string PeerCipher;
        /** @brief 服务端调整写模式前的模式位。 */
        std::uint32_t ModeBefore{0};
        /** @brief 服务端调整写模式后的模式位。 */
        std::uint32_t ModeAfter{0};
        /** @brief 上层写回调进入时服务端的模式位。 */
        std::uint32_t ModeAtReturn{0};
        /** @brief 握手后对端 TLS 的模式位。 */
        std::uint32_t PeerMode{0};
        /** @brief 上层写回调进入时对端的模式位。 */
        std::uint32_t PeerModeAtReturn{0};
        /** @brief 服务端实际协商的 TLS 版本。 */
        int ServerVersion{0};
        /** @brief 对端实际协商的 TLS 版本。 */
        int PeerVersion{0};
        /** @brief 上层写完成回调的调用次数。 */
        std::size_t UpperCalls{0};
        /** @brief 上层写完成回调报告的字节数。 */
        std::size_t UpperBytes{0};
        /** @brief 对端读取到的明文字节数。 */
        std::size_t PeerBytes{0};
        /** @brief 被暂存的单次底层写完成字节数。 */
        std::size_t HeldBytes{0};
        /** @brief 测试门累计观察到的底层写入字节数。 */
        std::size_t HeldTotalBytes{0};
        /** @brief 两端 TLS 握手是否完成。 */
        bool HandshakeComplete{false};
        /** @brief 对端证书验证是否成功。 */
        bool PeerVerified{false};
        /** @brief 是否已经发起服务端写入。 */
        bool WriteAttempted{false};
        /** @brief 上层写回调是否在 Worker 执行。 */
        bool UpperOnWorker{false};
        /** @brief 上层写回调是否已经返回。 */
        bool UpperReturned{false};
        /** @brief 是否已向等待方发送返回通知。 */
        bool WakeSent{false};
        /** @brief 暂存的底层写入是否满足预期成功条件。 */
        bool HeldSuccessful{false};
        /** @brief 对端收到的明文是否与发送前缀一致。 */
        bool PrefixMatched{false};
        /** @brief 底层回调被拦住时是否观察到有效前缀。 */
        bool PrefixWhileHeld{false};
        /** @brief 写操作是否安装了取消槽处理器。 */
        bool CancellationSlotInstalled{false};
        /** @brief 测试是否已经发送取消信号。 */
        bool CancellationEmitted{false};
        /** @brief 是否释放了暂存的原始底层完成回调。 */
        bool ReleasedOriginal{false};
        /** @brief 启动前排入 Worker 的围栏是否已执行。 */
        bool PreLaunchFencePassed{false};
        /** @brief 提交取消前写入时是否处于 Worker 之外。 */
        bool PreSubmitOutsideWorker{false};
        /** @brief 启动前是否确认底层写入尚未开始。 */
        bool PreSocketIdle{false};
        /** @brief 是否观察到写入启动前的取消条件。 */
        bool PreCancelBeforeLaunch{false};
        /** @brief 是否已经请求关闭服务端。 */
        bool ServerCloseAttempted{false};
        /** @brief 是否已经请求关闭对端。 */
        bool PeerCloseAttempted{false};
        /** @brief 服务端 TLS 活动是否已经退休。 */
        bool ServerTlsRetired{false};
        /** @brief 对端 TLS 活动是否已经退休。 */
        bool PeerTlsRetired{false};
        /** @brief 写入门活动是否已经退休。 */
        bool GateRetired{false};
        /** @brief 服务端底层载体活动是否已经退休。 */
        bool ServerLeafRetired{false};
        /** @brief 对端载体活动是否已经退休。 */
        bool PeerRetired{false};
        /** @brief 场景是否触发截止超时。 */
        bool TimedOut{false};
        /** @brief 测试驱动是否结束。 */
        bool Finished{false};
    };
} // namespace
