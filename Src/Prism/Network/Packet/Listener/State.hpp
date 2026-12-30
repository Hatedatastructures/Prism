/**
 * @file State.hpp
 * @brief UDP 监听器共享状态、发送与接收方法声明。
 */
#pragma once

#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Network/Packet/Listener.hpp>
#include <Prism/Network/Packet/ReceiveWindow.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ip/udp.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

#ifdef _WIN32
// clang-format off
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
// clang-format on
#endif

namespace Prism::Boundary
{
    /**
     * @brief 配置监听 UDP 套接字的内核缓冲并关闭 Windows ICMP 重置中断。
     * @param Socket 已打开的 UDP 套接字。
     */
    auto ConfigureDatagramSocketBuffers(Net::ip::udp::socket& Socket) noexcept
        -> void;

    /**
     * @brief 将当前异常转换为系统错误码。
     * @return 保留原生系统错误；分配失败返回内存错误，其他异常返回 I/O 错误。
     * @note 须在有活动异常的 catch 中调用。
     */
    [[nodiscard]] auto CurrentExceptionError() noexcept
        -> boost::system::error_code;

    /**
     * @brief 判断接收错误是否属于可继续接收的瞬态错误。
     * @param Error 本次接收返回的原生错误码。
     * @return 可忽略并继续下一次接收时为 true，否则为 false。
     */
    [[nodiscard]] auto IsRecoverableReceiveError(boost::system::error_code Error) noexcept
        -> bool;

    /** @brief 持有 UDP 监听 socket、接收操作及停止排空状态。 */
    struct DatagramListener::State final : Prism::Contract::QuicDatagramSender,
                                           std::enable_shared_from_this<State>
    {
        /** @brief UDP 监听器按级别提升的停止请求。 */
        enum class StopMode : std::uint8_t
        {
            /** @brief 尚未请求停止接收。 */
            Running,
            /** @brief 请求取消接收但不要求关闭 socket。 */
            Receive,
            /** @brief 请求取消接收并关闭 socket。 */
            CloseSocket,
        };

        /**
         * @brief 借用接收槽中的包载荷并保存来源端点。
         * @note 载荷仅在接收槽复用前的同步交付期间有效。
         */
        struct ReceivedPacket final
        {
            /** @brief 同步交付时借用的接收槽载荷。 */
            std::span<const std::byte> Payload;
            /** @brief 包来源端点副本。 */
            Net::ip::udp::endpoint Peer;
        };

        /**
         * @brief 创建监听状态及其串行执行器、socket 和通知通道。
         * @param ExecutorValue 按值接收的底层执行器。
         */
        explicit State(Net::any_io_executor ExecutorValue)
            : Context(Prism::Executor::IoContextOwner::Find(ExecutorValue)),
              Executor(Prism::Executor::MakeNewStrand(ExecutorValue)), Socket(Executor), Completion(Executor, 1)
        {
        }

        /** @brief 已注册 executor 的独立 context pin 最后释放，晚于 socket 与等待 channel。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> Context;
        /** @brief 监听及接收处理使用的串行执行器。 */
        Net::any_io_executor Executor;
        /** @brief 监听器持有的 UDP socket。 */
        Net::ip::udp::socket Socket;
        /** @brief 通知等待接收排空的容量一通道。 */
        Net::experimental::channel<void(boost::system::error_code)> Completion;
        /** @brief 启动后用于包分类的共享分类器。 */
        std::shared_ptr<DatagramClassifier> Demux;
        /** @brief 启动后使用的单包处理回调。 */
        PacketHandler Handler;
        /** @brief 可选的接收错误回调。 */
        ErrorHandler OnError;
        /** @brief 可选的批量处理回调。 */
        BatchHandler OnBatch;
        /** @brief 成功绑定后保存的本地端点。 */
        Net::ip::udp::endpoint BoundEndpoint;
        /** @brief 跨线程发布的最高停止请求。 */
        std::atomic<StopMode> RequestedStop{StopMode::Running};
        /** @brief 是否曾成功完成绑定和接收启动。 */
        std::atomic<bool> Bound{false};
        /** @brief 监听器记录的接收就绪标志。 */
        std::atomic<bool> Ready{false};
        /** @brief 是否已启动过接收尝试。 */
        bool Started{false};
        /** @brief 接收处理是否已标记完成。 */
        bool ReceiveLoopCompleted{false};
        /** @brief 接收处理是否因错误进入终止阶段。 */
        bool ReceiveTerminating{false};
        /** @brief 是否已投递接收结果交付任务。 */
        bool DeliveryPosted{false};
        /** @brief 接收结果交付任务是否正在运行。 */
        bool DeliveryRunning{false};
        /** @brief 是否已尝试投递接收槽退休任务。 */
        bool RetirementPosted{false};
        /** @brief 是否已尝试按单包路径交付首个接收项。 */
        bool DeliveredFirst{false};
        /** @brief 尚未收到完成回调的接收操作数。 */
        std::size_t ReceivesOutstanding{0U};
        /** @brief 持有接收缓冲及按序完成状态的窗口。 */
        std::unique_ptr<Detail::ReceiveWindow> ReceiveSlots;
        /** @brief 执行域上已尝试应用的停止级别。 */
        StopMode AppliedStop{StopMode::Running};
        /** @brief 尝试单包交付及批回调接纳的包累计数。 */
        std::atomic<std::uint64_t> PacketsReceived{0};
        /** @brief 监听侧记录的拒绝或包处理错误次数。 */
        std::atomic<std::uint64_t> PacketsRejected{0};
        /** @brief 最近记录的错误；读取须与更新同步。 */
        boost::system::error_code LastError;

        /**
         * @brief 查询是否已发布停止请求。
         * @return 停止级别不是 Running 时为 true，否则为 false。
         */
        [[nodiscard]] auto IsStopping() const noexcept
            -> bool;

        /**
         * @brief 查询接收处理是否正在结束。
         * @return 已请求停止或接收进入终止阶段时为 true，否则为 false。
         */
        [[nodiscard]] auto IsReceiveEnding() const noexcept
            -> bool;

        /**
         * @brief 查询是否存在可交付的连续完成槽。
         * @return 未进入结束阶段且接收窗口有就绪槽时为 true，否则为 false。
         * @note 调用时接收窗口须非空。
         */
        [[nodiscard]] auto HasReadyReceive() const noexcept
            -> bool;

        /**
         * @brief 判断当前前缀是否可尝试批量交付。
         * @param Packets 同步借用的接收包视图。
         * @return 有批回调、至少两个包且首包非空时为 true，否则为 false。
         */
        [[nodiscard]] auto CanOfferBatch(std::span<const ReceivedPacket> Packets) const noexcept
            -> bool;

        /**
         * @brief 判断是否可安排接收槽退休。
         * @return 已启动、未完成且未安排退休，接收正在结束且无在途接收或交付任务时为 true，否则为 false。
         */
        [[nodiscard]] auto CanFinishReceives() const noexcept
            -> bool;

        /**
         * @brief 判断接收状态及停止请求是否满足排空完成条件。
         * @return 接收未启动或已标记完成，且停止请求已应用时为 true，否则为 false。
         */
        [[nodiscard]] auto CanDrain() const noexcept
            -> bool;

        /** @brief 应用更高等级的停止请求，尝试取消接收并按需关闭 socket。 */
        auto ApplyStop() noexcept
            -> void;

        /** @brief 满足排空条件时尝试向完成通道投递通知。 */
        auto NotifyDrain() noexcept
            -> void;

        /**
         * @brief 保存错误并调用可选错误回调。
         * @param Error 要记录和报告的错误码。
         * @note 错误回调抛出的异常被忽略。
         */
        auto ReportReceiveError(boost::system::error_code Error) noexcept
            -> void;

        /**
         * @brief 分类并同步交付单个非空包。
         * @param Packet 同步借用的包和来源。
         * @param Cached 可选的同步借用分类结果；为空时重新分类。
         * @note 空包计为拒绝；处理异常转换为包错误并报告。
         */
        auto DeliverPacket(const ReceivedPacket& Packet, const DatagramClassification* Cached)
            -> void;

        /**
         * @brief 对连续包尝试同步批量分类与交付。
         * @param Packets 同步借用的包；数量不得超过接收批上限。
         * @param FirstClassification 同步借用的首包分类结果。
         * @return 批回调接纳的包数；条件不满足或回调异常时为零。
         */
        [[nodiscard]] auto DeliverKnownBatch(std::span<const ReceivedPacket> Packets,
            const DatagramClassification& FirstClassification)
            -> std::size_t;

        /**
         * @brief 按顺序以单包或批量方式交付接收前缀。
         * @param Packets 同步借用的非空包前缀。
         */
        auto DeliverReady(std::span<const ReceivedPacket> Packets)
            -> void;

        /** @brief 为接收窗口提交操作，直到窗口填满或接收结束。 */
        auto StartReceives()
            -> void;

        /**
         * @brief 为指定接收槽提交一次接收。
         * @param Index 有效接收窗口槽位下标。
         * @note 提交异常会转为接收终止错误。
         */
        auto SubmitReceive(std::size_t Index) noexcept
            -> void;

        /**
         * @brief 记录接收完成并按需投递有序交付。
         * @param Index 完成的接收槽位下标。
         * @param Error 接收操作结果。
         * @param Size 本次接收到的字节数。
         */
        auto ReceiveCompleted(std::size_t Index, boost::system::error_code Error, std::size_t Size) noexcept
            -> void;

        /** @brief 按序交付已完成的接收槽并重提可继续接收的槽位。 */
        auto DeliverCompleted() noexcept
            -> void;

        /**
         * @brief 终止接收并取消在途接收槽。
         * @param Error 首次终止时要报告的错误码。
         */
        auto FailReceive(boost::system::error_code Error) noexcept
            -> void;

        /**
         * @brief 条件满足时安排接收槽退休并通知排空。
         * @note 投递失败时标记接收完成，但接收槽保留至状态析构。
         */
        auto FinishReceives() noexcept
            -> void;

        /**
         * @brief 在监听 socket 上发送一个包。
         * @param Payload 借用的载荷字节，须保持有效直至异步操作结束。
         * @param Peer 同步借用并复制的目标端点。
         * @return 等待发送结束并返回错误码；成功时为空错误。
         */
        [[nodiscard]] auto SendTo(const std::span<const std::byte> Payload,
            const boost::asio::ip::udp::endpoint& Peer)
            -> Net::awaitable<boost::system::error_code> override
        {
            return SendOwned(shared_from_this(), Payload, Peer);
        }

        /**
         * @brief 在与监听执行域一致且无阻塞时尝试同步批量发送（含 USO 分段）。
         * @param Payloads 借用的包视图及其字节，须保持有效至返回。
         * @param Peer 借用的目标端点。
         * @param[out] OutError 同步发送遇到硬错误时写入。
         * @return 命中同步发送时返回本次消耗包数，跨执行域或需异步等待返回 std::nullopt。
         */
        [[nodiscard]] auto TrySendBatchSync(std::span<const std::span<const std::byte>> Payloads,
            const boost::asio::ip::udp::endpoint& Peer, boost::system::error_code& OutError) noexcept
            -> std::optional<std::size_t> override;

        /**
         * @brief 在 socket 执行域按序发送包。
         * @param Payloads 借用的包视图及其字节，须保持有效至等待结束。
         * @param Peer 借用的目标端点，须保持有效至等待结束。
         * @return 按序返回逐包错误；一般在首个失败后截断，无法派发时每包均返回取消错误。
         * @details 直接发送受阻时等待异步发送。
         */
        [[nodiscard]] auto SendBatch(std::span<const std::span<const std::byte>> Payloads,
            const boost::asio::ip::udp::endpoint& Peer)
            -> Net::awaitable<std::vector<boost::system::error_code>> override
        {
            co_return co_await SendBatchOwned(shared_from_this(), Payloads, Peer);
        }

        /**
         * @brief 保活监听状态并将批量发送切换到其执行域。
         * @param Owner 按值保活的非空监听状态。
         * @param Payloads 借用的包视图数组及其字节，须保持有效直至协程结束。
         * @param Peer 按值接收的目标端点。
         * @return 等待发送结束并返回逐包错误；上下文不可派发时每包返回取消错误。
         * @note 其他派发异常可能传播。
         */
        [[nodiscard]] static auto SendBatchOwned(std::shared_ptr<State> Owner,
            std::span<const std::span<const std::byte>> Payloads, boost::asio::ip::udp::endpoint Peer)
            -> Net::awaitable<std::vector<boost::system::error_code>>;

        /**
         * @brief 在监听执行域按序发送包，适用时尝试分段发送。
         * @param Owner 按值保活的非空监听状态。
         * @param Payloads 借用的包视图数组及其字节，须保持有效直至协程结束。
         * @param Peer 按值接收的目标端点。
         * @return 返回逐包发送错误；通常在首个失败后截断。
         */
        [[nodiscard]] static auto SendBatchOnExecutor(std::shared_ptr<State> Owner,
            std::span<const std::span<const std::byte>> Payloads, boost::asio::ip::udp::endpoint Peer)
            -> Net::awaitable<std::vector<boost::system::error_code>>;

    private:
        /** @brief 一次 USO 发送的聚合大小与内核分段大小。 */
        struct UsoSegments final
        {
            /** @brief 暂存区中待发送的总字节数。 */
            std::size_t TotalBytes;
            /** @brief 单个内核分段的字节数。 */
            std::size_t SegmentBytes;
        };

        /** @brief 当前 socket 的 UDP 分段发送支持状态。 */
        enum class UsoSupport : std::uint8_t
        {
            /** @brief 尚未确认支持状态。 */
            Unknown,
            /** @brief 已成功使用分段发送。 */
            Supported,
            /** @brief 已确认不支持分段发送。 */
            Unsupported,
        };
        /** @brief 单次 UDP 分段发送的结果。 */
        enum class UsoSendResult : std::uint8_t
        {
            /** @brief 聚合字节已成功发送。 */
            Success,
            /** @brief 发送失败，调用方可回退逐包发送。 */
            Failed,
            /** @brief 当前平台或 socket 不支持分段发送。 */
            Unsupported,
        };

        /**
         * @brief 尝试合并连续包并通过 USO 一次发送。
         * @param Payloads 待发送包视图切片。
         * @param Peer 同步借用的目标端点。
         * @return 成功分段发送的包数；未命中或失败时返回零。
         */
        [[nodiscard]] auto TrySendUsoRun(std::span<const std::span<const std::byte>> Payloads,
            const boost::asio::ip::udp::endpoint& Peer) noexcept
            -> std::size_t;

        /**
         * @brief 使用暂存区尝试一次 UDP 分段发送。
         * @param Owner 同步借用的非空监听状态。
         * @param Peer 同步借用的目标端点。
         * @param Segments 暂存区的总长度和分段长度。
         * @return 返回发送成功、失败或不支持。
         * @note 暂存区的一次拷贝用于减少系统调用。
         */
        [[nodiscard]] static auto SendUsoSegments(State& Owner,
            const boost::asio::ip::udp::endpoint& Peer, UsoSegments Segments) noexcept
            -> UsoSendResult;

    public:
        /** @brief 分段发送时聚合连续包的暂存区。 */
        std::array<std::byte, 64U * 1024U> UsoStaging{};
        /** @brief 当前 socket 的分段发送支持状态。 */
        UsoSupport UsoState{UsoSupport::Unknown};
#ifdef _WIN32
        /** @brief 按需获取的 Windows 分段发送函数。 */
        LPFN_WSASENDMSG UsoSendMsg{nullptr};
        /** @brief 启用 URO 后缓存的 Windows WSARecvMsg 指针。 */
        LPFN_WSARECVMSG UroRecvMsg{nullptr};
#endif

        /**
         * @brief 保活 socket owner 并将发送切换到其执行域。
         * @param Owner 按值保活的非空监听状态。
         * @param Payload 借用的载荷字节，须保持有效直至协程结束。
         * @param Peer 按值接收的目标端点。
         * @return 等待发送结束并返回错误码；上下文不可派发时返回取消错误。
         * @note 其他派发异常可能传播。
         */
        [[nodiscard]] static auto SendOwned(std::shared_ptr<State> Owner, std::span<const std::byte> Payload,
            boost::asio::ip::udp::endpoint Peer)
            -> Net::awaitable<boost::system::error_code>;

        /**
         * @brief 在监听执行域尝试发送单个包。
         * @param Owner 按值保活的非空监听状态。
         * @param Payload 借用的载荷字节，须保持有效直至协程结束。
         * @param Peer 按值接收的目标端点。
         * @return 等待发送结束并返回错误码；停止或 socket 未打开时返回取消，短写返回消息大小错误。
         */
        [[nodiscard]] static auto SendOnExecutor(std::shared_ptr<State> Owner,
            std::span<const std::byte> Payload, boost::asio::ip::udp::endpoint Peer)
            -> Net::awaitable<boost::system::error_code>;
    };
} // namespace Prism::Boundary
