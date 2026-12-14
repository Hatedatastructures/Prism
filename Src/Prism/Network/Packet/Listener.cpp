/** @file Listener.cpp @brief UDP listener 与借用 socket sender 的出线实现。 */

#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Network/Packet/Listener.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/socket_base.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/container/static_vector.hpp>
#include <boost/system/errc.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <new>
#include <span>
#include <system_error>
#include <utility>

#include "ReceiveWindow.hpp"

#ifdef _WIN32
// clang-format off
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
// clang-format on
#ifndef UDP_SEND_MSG_SIZE
#define UDP_SEND_MSG_SIZE 2
#endif
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
#elif defined(__linux__)
#include <cerrno>
#include <netinet/udp.h>
#include <sys/socket.h>
#endif

namespace Prism::Boundary
{
    namespace
    {
        /**
         * @brief 配置监听 UDP 套接字的内核缓冲并关闭 Windows ICMP 重置中断。
         * @param Socket 已打开的 UDP 套接字。
         */
        auto ConfigureDatagramSocketBuffers(Net::ip::udp::socket& Socket) noexcept
            -> void
        {
#ifdef _WIN32
            BOOL NewBehavior = FALSE;
            DWORD Returned = 0;
            (void)::WSAIoctl(static_cast<SOCKET>(Socket.native_handle()), SIO_UDP_CONNRESET, &NewBehavior,
                sizeof(NewBehavior), nullptr, 0, &Returned, nullptr, nullptr);
#endif
            constexpr std::array<int, 4> Candidates{8 * 1024 * 1024, 4 * 1024 * 1024, 2 * 1024 * 1024,
                1024 * 1024};
            for (const auto Bytes : Candidates)
            {
                boost::system::error_code Ignored;
                Socket.set_option(Net::socket_base::receive_buffer_size(Bytes), Ignored);
                if (!Ignored)
                {
                    break;
                }
            }
            for (const auto Bytes : Candidates)
            {
                boost::system::error_code Ignored;
                Socket.set_option(Net::socket_base::send_buffer_size(Bytes), Ignored);
                if (!Ignored)
                {
                    break;
                }
            }
        }

        /**
         * @brief 将当前异常转换为系统错误码。
         * @return 保留原生系统错误；分配失败返回内存错误，其他异常返回 I/O 错误。
         * @note 须在有活动异常的 catch 中调用。
         */
        [[nodiscard]] auto CurrentExceptionError() noexcept
            -> boost::system::error_code
        {
            try
            {
                throw;
            }
            catch (const boost::system::system_error& Error)
            {
                return Error.code();
            }
            catch (const std::system_error& Error)
            {
                return boost::system::error_code(Error.code());
            }
            catch (const std::bad_alloc&)
            {
                return boost::system::errc::make_error_code(boost::system::errc::not_enough_memory);
            }
            catch (...)
            {
                return boost::system::errc::make_error_code(boost::system::errc::io_error);
            }
        }
    } // namespace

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

        /** @brief 借用接收槽中的包载荷并保存来源端点。
         * @note 载荷仅在接收槽复用前的同步交付期间有效。 */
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
            -> Net::awaitable<std::vector<boost::system::error_code>>
        {
            if (Owner->Context && !Owner->Context->CanDispatch())
            {
                std::vector<boost::system::error_code> Aborted(Payloads.size(),
                    boost::asio::error::operation_aborted);
                co_return Aborted;
            }
            const auto Current = co_await Net::this_coro::executor;
            if (Current == Owner->Executor)
            {
                co_return co_await SendBatchOnExecutor(Owner, Payloads, std::move(Peer));
            }
            co_return co_await Net::co_spawn(Owner->Executor,
                SendBatchOnExecutor(Owner, Payloads, std::move(Peer)), Net::use_awaitable);
        }

        /**
         * @brief 在监听执行域按序发送包，适用时尝试分段发送。
         * @param Owner 按值保活的非空监听状态。
         * @param Payloads 借用的包视图数组及其字节，须保持有效直至协程结束。
         * @param Peer 按值接收的目标端点。
         * @return 返回逐包发送错误；通常在首个失败后截断。
         */
        [[nodiscard]] static auto SendBatchOnExecutor(std::shared_ptr<State> Owner,
            std::span<const std::span<const std::byte>> Payloads, boost::asio::ip::udp::endpoint Peer)
            -> Net::awaitable<std::vector<boost::system::error_code>>
        {
            std::vector<boost::system::error_code> Results;
            Results.reserve(Payloads.size());
            const auto Canceled =
                boost::system::errc::make_error_code(boost::system::errc::operation_canceled);
            for (std::size_t Index = 0; Index < Payloads.size();)
            {
                if (Owner->IsStopping() || !Owner->Socket.is_open())
                {
                    Results.push_back(Canceled);
                    break;
                }
                const auto& Payload = Payloads[Index];

                // USO 聚合直发：Windows 上 quic-go 没有 GSO，UDP_SEND_MSG_SIZE 把同尺寸
                // 连续包合并为单次 syscall 由内核分段，是结构性的反超点。仅当 ≥2 个同尺寸
                // 连续包、聚合尺寸适配暂存且 socket 支持时启用；任何不支持/失败信号
                // 都回退逐包直发，逐包错误按序保留。
                if (Owner->UsoState != UsoSupport::Unsupported && Payload.size() <= 1472U &&
                    Payload.size() >= 1200U)
                {
                    std::size_t RunLength = 1;
                    while (Index + RunLength < Payloads.size() &&
                        Payloads[Index + RunLength].size() == Payload.size())
                    {
                        ++RunLength;
                    }
                    const auto MaxSegments = (std::min)(RunLength, Owner->UsoStaging.size() / Payload.size());
                    if (MaxSegments >= 2U)
                    {
                        std::size_t Offset = 0;
                        for (std::size_t Segment = 0; Segment < MaxSegments; ++Segment)
                        {
                            std::memcpy(Owner->UsoStaging.data() + Offset, Payloads[Index + Segment].data(),
                                Payload.size());
                            Offset += Payload.size();
                        }
                        const auto Sent = SendUsoSegments(Owner, Peer, UsoSegments{Offset, Payload.size()});
                        if (Sent == UsoSendResult::Success)
                        {
                            for (std::size_t Segment = 0; Segment < MaxSegments; ++Segment)
                            {
                                Results.push_back(boost::system::error_code{});
                            }
                            Index += MaxSegments;
                            continue;
                        }
                        if (Sent == UsoSendResult::Unsupported)
                        {
                            Owner->UsoState = UsoSupport::Unsupported;
                        }
                        // Unsupported/WouldBlock/其余失败一律落到逐包路径处理首个包；
                        // 批量剩余包由下一轮循环重新评估。
                    }
                }

                boost::system::error_code Error;
                const auto Direct =
                    Owner->Socket.send_to(Net::buffer(Payload.data(), Payload.size()), Peer, 0, Error);
                if (!Error)
                {
                    if (Direct != Payload.size())
                    {
                        Results.push_back(
                            boost::system::errc::make_error_code(boost::system::errc::message_size));
                        break;
                    }
                    Results.push_back(Error);
                    ++Index;
                    continue;
                }
                if (Error != Net::error::would_block && Error != Net::error::try_again)
                {
                    Results.push_back(Error);
                    break;
                }
                Error.clear();
                const auto Length =
                    co_await Owner->Socket.async_send_to(Net::buffer(Payload.data(), Payload.size()), Peer,
                        Net::redirect_error(Net::use_awaitable, Error));
                if (!Error && Length != Payload.size())
                {
                    Error = boost::system::errc::make_error_code(boost::system::errc::message_size);
                }
                Results.push_back(Error);
                if (Error)
                {
                    break;
                }
                ++Index;
            }
            co_return Results;
        }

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
         * @brief 使用暂存区尝试一次 UDP 分段发送。
         * @param Owner 同步借用的非空监听状态。
         * @param Peer 同步借用的目标端点。
         * @param Segments 暂存区的总长度和分段长度。
         * @return 返回发送成功、失败或不支持；非 Windows 平台返回不支持。
         * @note 暂存区的一次拷贝用于减少系统调用。
         */
        [[nodiscard]] static auto SendUsoSegments(const std::shared_ptr<State>& Owner,
            const boost::asio::ip::udp::endpoint& Peer, const UsoSegments Segments)
            -> UsoSendResult
        {
#ifdef _WIN32
            if (Owner->UsoSendMsg == nullptr)
            {
                GUID Guid = WSAID_WSASENDMSG;
                DWORD Bytes = 0;
                LPFN_WSASENDMSG SendMsg = nullptr;
                if (WSAIoctl(Owner->Socket.native_handle(), SIO_GET_EXTENSION_FUNCTION_POINTER, &Guid,
                        sizeof(Guid), &SendMsg, sizeof(SendMsg), &Bytes, nullptr, nullptr) != 0 ||
                    SendMsg == nullptr)
                {
                    return UsoSendResult::Unsupported;
                }
                Owner->UsoSendMsg = SendMsg;
            }
            WSABUF Buffer{static_cast<ULONG>(Segments.TotalBytes),
                reinterpret_cast<CHAR*>(Owner->UsoStaging.data())};
            std::array<std::uint8_t, WSA_CMSG_SPACE(sizeof(DWORD))> Control{};
            WSAMSG Message{};
            Message.name = const_cast<sockaddr*>(Peer.data());
            Message.namelen = static_cast<int>(Peer.size());
            Message.lpBuffers = &Buffer;
            Message.dwBufferCount = 1;
            Message.Control.buf = reinterpret_cast<char*>(Control.data());
            Message.Control.len = static_cast<ULONG>(Control.size());
            auto* Header = WSA_CMSG_FIRSTHDR(&Message);
            Header->cmsg_level = IPPROTO_UDP;
            Header->cmsg_type = UDP_SEND_MSG_SIZE;
            Header->cmsg_len = WSA_CMSG_LEN(sizeof(DWORD));
            *reinterpret_cast<DWORD*>(WSA_CMSG_DATA(Header)) = static_cast<DWORD>(Segments.SegmentBytes);
            DWORD Sent = 0;
            const auto Result =
                Owner->UsoSendMsg(Owner->Socket.native_handle(), &Message, 0, &Sent, nullptr, nullptr);
            if (Result == 0 && Sent == Segments.TotalBytes)
            {
                Owner->UsoState = UsoSupport::Supported;
                return UsoSendResult::Success;
            }
            const auto Error = WSAGetLastError();
            if (Result != 0 &&
                (Error == WSAEINVAL || Error == WSAEPFNOSUPPORT || Error == WSAEOPNOTSUPP ||
                    Error == WSAEPROTONOSUPPORT))
            {
                return UsoSendResult::Unsupported;
            }
            return UsoSendResult::Failed;
#elif defined(__linux__) && defined(UDP_SEGMENT)
            iovec Buffer{};
            Buffer.iov_base = Owner->UsoStaging.data();
            Buffer.iov_len = Segments.TotalBytes;
            std::array<std::uint8_t, CMSG_SPACE(sizeof(std::uint16_t))> Control{};
            msghdr Message{};
            Message.msg_name = const_cast<sockaddr*>(Peer.data());
            Message.msg_namelen = static_cast<socklen_t>(Peer.size());
            Message.msg_iov = &Buffer;
            Message.msg_iovlen = 1;
            Message.msg_control = Control.data();
            Message.msg_controllen = Control.size();
            auto* Header = CMSG_FIRSTHDR(&Message);
            Header->cmsg_level = SOL_UDP;
            Header->cmsg_type = UDP_SEGMENT;
            Header->cmsg_len = CMSG_LEN(sizeof(std::uint16_t));
            const auto SegmentSize = static_cast<std::uint16_t>(Segments.SegmentBytes);
            std::memcpy(CMSG_DATA(Header), &SegmentSize, sizeof(SegmentSize));
            const auto Sent = ::sendmsg(Owner->Socket.native_handle(), &Message, MSG_NOSIGNAL);
            if (Sent >= 0 && static_cast<std::size_t>(Sent) == Segments.TotalBytes)
            {
                Owner->UsoState = UsoSupport::Supported;
                return UsoSendResult::Success;
            }
            const auto Error = errno;
            if (Sent < 0 && (Error == EINVAL || Error == EOPNOTSUPP || Error == ENOPROTOOPT || Error == EIO))
            {
                return UsoSendResult::Unsupported;
            }
            return UsoSendResult::Failed;
#else
            (void)Owner;
            (void)Peer;
            (void)Segments;
            return UsoSendResult::Unsupported;
#endif
        }

    public:
        /** @brief 分段发送时聚合连续包的暂存区。 */
        std::array<std::byte, 64U * 1024U> UsoStaging{};
        /** @brief 当前 socket 的分段发送支持状态。 */
        UsoSupport UsoState{UsoSupport::Unknown};
#ifdef _WIN32
        /** @brief 按需获取的 Windows 分段发送函数。 */
        LPFN_WSASENDMSG UsoSendMsg{nullptr};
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
            -> Net::awaitable<boost::system::error_code>
        {
            if (Owner->Context && !Owner->Context->CanDispatch())
            {
                co_return boost::asio::error::operation_aborted;
            }
            const auto Current = co_await Net::this_coro::executor;
            if (Current == Owner->Executor)
            {
                co_return co_await SendOnExecutor(Owner, Payload, std::move(Peer));
            }
            co_return co_await Net::co_spawn(Owner->Executor, SendOnExecutor(Owner, Payload, std::move(Peer)),
                Net::use_awaitable);
        }

        /**
         * @brief 在监听执行域尝试发送单个包。
         * @param Owner 按值保活的非空监听状态。
         * @param Payload 借用的载荷字节，须保持有效直至协程结束。
         * @param Peer 按值接收的目标端点。
         * @return 等待发送结束并返回错误码；停止或 socket 未打开时返回取消，短写返回消息大小错误。
         */
        [[nodiscard]] static auto SendOnExecutor(std::shared_ptr<State> Owner,
            std::span<const std::byte> Payload, boost::asio::ip::udp::endpoint Peer)
            -> Net::awaitable<boost::system::error_code>
        {
            if (Owner->IsStopping() || !Owner->Socket.is_open())
            {
                co_return boost::system::errc::make_error_code(boost::system::errc::operation_canceled);
            }
            boost::system::error_code Error;
            // 非阻塞 socket 直发：QUIC/UDP 热路径上每包一次 IOCP 完成往返是纯开销；
            // 内核缓冲满才回退异步等待。UDP 无部分写。
            const auto Direct =
                Owner->Socket.send_to(Net::buffer(Payload.data(), Payload.size()), Peer, 0, Error);
            if (!Error)
            {
                if (Direct != Payload.size())
                {
                    co_return boost::system::errc::make_error_code(boost::system::errc::message_size);
                }
                co_return Error;
            }
            if (Error != Net::error::would_block && Error != Net::error::try_again)
            {
                co_return Error;
            }
            Error.clear();
            const auto Length =
                co_await Owner->Socket.async_send_to(Net::buffer(Payload.data(), Payload.size()), Peer,
                    Net::redirect_error(Net::use_awaitable, Error));
            if (!Error && Length != Payload.size())
            {
                Error = boost::system::errc::make_error_code(boost::system::errc::message_size);
            }
            co_return Error;
        }
    };

    auto DatagramListener::State::IsStopping() const noexcept
        -> bool
    {
        return RequestedStop.load(std::memory_order_acquire) != StopMode::Running;
    }

    auto DatagramListener::State::IsReceiveEnding() const noexcept
        -> bool
    {
        return IsStopping() || ReceiveTerminating;
    }

    auto DatagramListener::State::HasReadyReceive() const noexcept
        -> bool
    {
        return !IsReceiveEnding() && ReceiveSlots->HasReady();
    }

    auto DatagramListener::State::CanOfferBatch(const std::span<const ReceivedPacket> Packets) const noexcept
        -> bool
    {
        return OnBatch && Packets.size() >= 2U && !Packets.front().Payload.empty();
    }

    auto DatagramListener::State::CanFinishReceives() const noexcept
        -> bool
    {
        return Started && !ReceiveLoopCompleted && !RetirementPosted && IsReceiveEnding() &&
            ReceivesOutstanding == 0U && !DeliveryPosted && !DeliveryRunning;
    }

    auto DatagramListener::State::CanDrain() const noexcept
        -> bool
    {
        return (!Started || ReceiveLoopCompleted) &&
            AppliedStop >= RequestedStop.load(std::memory_order_acquire);
    }

    auto DatagramListener::State::ApplyStop() noexcept
        -> void
    {
        const auto Mode = RequestedStop.load(std::memory_order_acquire);
        if (Mode <= AppliedStop)
            return;

        Ready.store(false, std::memory_order_release);
        boost::system::error_code Error;
        Socket.cancel(Error);
        if (Mode == StopMode::CloseSocket)
            Socket.close(Error);
        AppliedStop = Mode;
    }

    auto DatagramListener::State::NotifyDrain() noexcept
        -> void
    {
        if (!CanDrain())
            return;
        try
        {
            (void)Completion.try_send(boost::system::error_code{});
        }
        catch (...)
        {
            // 后续 Drain() 仍可直接观察完成状态。
        }
    }

    auto DatagramListener::State::ReportReceiveError(const boost::system::error_code Error) noexcept
        -> void
    {
        LastError = Error;
        if (!OnError)
            return;
        try
        {
            OnError(Error);
        }
        catch (...)
        {
            // 诊断回调不能破坏 packet pump 生命周期。
        }
    }

    auto DatagramListener::State::DeliverPacket(const ReceivedPacket& Packet,
        const DatagramClassification* Cached)
        -> void
    {
        if (Packet.Payload.empty())
        {
            PacketsRejected.fetch_add(1U, std::memory_order_relaxed);
            return;
        }
        try
        {
            DatagramClassification Classification;
            if (Cached)
            {
                Classification = *Cached;
            }
            else
            {
                Classification = Demux->Classify(Packet.Payload);
            }
            const auto Sequence = PacketsReceived.fetch_add(1U, std::memory_order_relaxed) + 1U;
            Handler(BoundaryPacketView{Packet.Payload, Packet.Peer, Classification, Sequence});
        }
        catch (...)
        {
            ReportPacketError(shared_from_this(),
                boost::system::errc::make_error_code(boost::system::errc::io_error));
        }
    }

    auto DatagramListener::State::DeliverKnownBatch(const std::span<const ReceivedPacket> Packets,
        const DatagramClassification& FirstClassification)
        -> std::size_t
    {
        if (Packets.size() < 2U || IsStopping())
            return 0U;

        std::array<DatagramClassification, DatagramReceiveBatchLimit> Classifications;
        boost::container::static_vector<BoundaryPacketView, DatagramReceiveBatchLimit> Views;
        const auto FirstSequence = PacketsReceived.load(std::memory_order_relaxed) + 1U;
        try
        {
            for (const auto& Packet : Packets)
            {
                if (Packet.Payload.empty())
                    break;
                auto& Classification = Classifications[Views.size()];
                if (Views.empty())
                {
                    Classification = FirstClassification;
                }
                else
                {
                    Classification = Demux->Classify(Packet.Payload);
                }
                Views.emplace_back(BoundaryPacketView{Packet.Payload, Packet.Peer, Classification,
                    FirstSequence + Views.size()});
            }
            if (Views.size() < 2U || IsStopping())
                return 0U;

            const auto Accepted = (std::min)(Views.size(),
                OnBatch(std::span<const BoundaryPacketView>(Views.data(), Views.size())));
            PacketsReceived.fetch_add(Accepted, std::memory_order_relaxed);
            return Accepted;
        }
        catch (...)
        {
            // 批送回调契约要求只在未接纳时抛出，单包路径会重新取得路由。
            return 0U;
        }
    }

    auto DatagramListener::State::DeliverReady(std::span<const ReceivedPacket> Packets)
        -> void
    {
        if (!DeliveredFirst)
        {
            DeliverPacket(Packets.front(), nullptr);
            DeliveredFirst = true;
            Packets = Packets.subspan(1U);
        }
        if (IsStopping())
            return;
        if (Packets.empty())
            return;
        std::size_t Accepted = 0U;
        if (CanOfferBatch(Packets))
        {
            try
            {
                const auto Classification = Demux->Classify(Packets.front().Payload);
                Accepted = DeliverKnownBatch(Packets, Classification);
            }
            catch (...)
            {
                ReportPacketError(shared_from_this(),
                    boost::system::errc::make_error_code(boost::system::errc::io_error));
                return;
            }
        }
        for (const auto& Packet : Packets.subspan(Accepted))
        {
            if (IsStopping())
                break;
            DeliverPacket(Packet, nullptr);
        }
    }

    auto DatagramListener::State::StartReceives()
        -> void
    {
        for (std::size_t Index = 0;
            Index < Detail::ReceiveWindow::Depth && !ReceiveTerminating && !IsStopping(); ++Index)
            SubmitReceive(Index);
        FinishReceives();
    }

    auto DatagramListener::State::SubmitReceive(const std::size_t Index) noexcept
        -> void
    {
        try
        {
            auto& Slot = ReceiveSlots->At(Index);
            ++ReceivesOutstanding;
            Slot.InFlight = true;
            Socket.async_receive_from(Net::buffer(Slot.Buffer), Slot.Peer,
                Net::bind_cancellation_slot(Slot.Cancellation.slot(),
                    [Owner = shared_from_this(), Index](const boost::system::error_code Error,
                        const std::size_t Size) { Owner->ReceiveCompleted(Index, Error, Size); }));
        }
        catch (...)
        {
            --ReceivesOutstanding;
            ReceiveSlots->At(Index).InFlight = false;
            FailReceive(CurrentExceptionError());
        }
    }

    auto DatagramListener::State::ReceiveCompleted(const std::size_t Index,
        const boost::system::error_code Error, const std::size_t Size) noexcept
        -> void
    {
        --ReceivesOutstanding;
        ReceiveSlots->At(Index).InFlight = false;
        if (IsReceiveEnding())
        {
            FinishReceives();
            return;
        }
        auto ResultError = Error;
        if (!ResultError)
        {
            if (Size > Detail::ReceiveWindow::BufferSize)
                ResultError = boost::system::errc::make_error_code(boost::system::errc::message_size);
        }
        ReceiveSlots->Complete(Index, ResultError, Size);
        if (DeliveryPosted)
            return;
        DeliveryPosted = true;
        try
        {
            Net::post(Executor, [Owner = shared_from_this()] { Owner->DeliverCompleted(); });
        }
        catch (...)
        {
            DeliveryPosted = false;
            FailReceive(CurrentExceptionError());
        }
    }

    auto DatagramListener::State::DeliverCompleted() noexcept
        -> void
    {
        DeliveryPosted = false;
        DeliveryRunning = true;
        while (HasReadyReceive())
        {
            const auto Index = ReceiveSlots->NextIndex();
            const auto Error = ReceiveSlots->At(Index).Error;
            if (Error)
            {
                ReceiveSlots->Retire();
                if (!IsRecoverableReceiveError(Error))
                    FailReceive(Error);
                else
                    SubmitReceive(Index);
                continue;
            }
            std::array<ReceivedPacket, Detail::ReceiveWindow::Depth> Packets;
            std::size_t Count = 0U;
            const auto ReadyTotal = ReceiveSlots->ReadyCount();
            for (; Count < ReadyTotal && Count < Packets.size(); ++Count)
            {
                const auto SlotIdx = ReceiveSlots->ReadyIndexAt(Count);
                auto& Slot = ReceiveSlots->At(SlotIdx);
                if (!Slot.Completed || Slot.Error)
                    break;
                Packets[Count] = {std::span(Slot.Buffer).first(Slot.Size), Slot.Peer};
            }
            DeliverReady(std::span(Packets).first(Count));
            for (std::size_t Retired = 0; Retired < Count; ++Retired)
            {
                const auto SlotIndex = ReceiveSlots->NextIndex();
                ReceiveSlots->Retire();
                if (!IsReceiveEnding())
                    SubmitReceive(SlotIndex);
            }
        }
        DeliveryRunning = false;
        FinishReceives();
    }

    auto DatagramListener::State::FailReceive(const boost::system::error_code Error) noexcept
        -> void
    {
        if (!ReceiveTerminating)
        {
            ReceiveTerminating = true;
            Ready.store(false, std::memory_order_release);
            for (std::size_t Index = 0; Index < Detail::ReceiveWindow::Depth; ++Index)
            {
                auto& Slot = ReceiveSlots->At(Index);
                if (Slot.InFlight)
                    Slot.Cancellation.emit(Net::cancellation_type::terminal);
            }
            ReportReceiveError(Error);
        }
        FinishReceives();
    }

    auto DatagramListener::State::FinishReceives() noexcept
        -> void
    {
        if (!CanFinishReceives())
            return;
        Ready.store(false, std::memory_order_release);
        RetirementPosted = true;
        try
        {
            // 退栈后在同一 strand 释放槽，避免取消回调仍借用槽内状态。
            Net::post(Executor,
                [Owner = shared_from_this()]
                {
                    Owner->ReceiveSlots.reset();
                    Owner->ReceiveLoopCompleted = true;
                    Owner->ApplyStop();
                    Owner->NotifyDrain();
                });
        }
        catch (...)
        {
            // 退休任务无法投递时保留接收槽到 state 析构，并在 strand 发布已完成事实。
            ReportReceiveError(CurrentExceptionError());
            ReceiveLoopCompleted = true;
            ApplyStop();
            NotifyDrain();
        }
    }

    auto IsRecoverableReceiveError(const boost::system::error_code Error) noexcept
        -> bool
    {
        return Error == Net::error::connection_refused || Error == Net::error::connection_reset ||
            Error == Net::error::message_size || Error == Net::error::no_buffer_space ||
            Error == Net::error::no_memory || Error == Net::error::host_unreachable ||
            Error == Net::error::network_unreachable || Error == Net::error::connection_aborted ||
            Error == Net::error::interrupted || Error == Net::error::try_again ||
            Error == Net::error::would_block;
    }

    DatagramSender::DatagramSender(std::shared_ptr<Net::ip::udp::socket> Socket) : Socket_(std::move(Socket))
    {
    }

    auto DatagramSender::TryDirect(Prism::Contract::DatagramPacket& Packet)
        -> std::optional<bool>
    {
        (void)Packet;
        return std::nullopt;
    }

    auto DatagramSender::Send(Prism::Contract::DatagramPacket Packet)
        -> Net::awaitable<boost::system::error_code>
    {
        const auto Socket = Socket_.lock();
        if (!Socket)
        {
            co_return Net::error::operation_aborted;
        }
        const auto Current = co_await Net::this_coro::executor;
        if (Current == Socket->get_executor())
        {
            co_return co_await SendOnExecutor(Socket, std::move(Packet));
        }
        co_return co_await Net::co_spawn(Socket->get_executor(), SendOnExecutor(Socket, std::move(Packet)),
            Net::use_awaitable);
    }

    auto DatagramSender::SendOnExecutor(std::shared_ptr<Net::ip::udp::socket> Socket,
        Prism::Contract::DatagramPacket Packet)
        -> Net::awaitable<boost::system::error_code>
    {
        if (!Socket->is_open())
        {
            co_return Net::error::operation_aborted;
        }
        boost::system::error_code Error;
        // UDP socket 非阻塞时同步 send_to 立即完成：先尝试直发，
        // 命中就省掉每包一次 IOCP 完成投递往返；内核缓冲满（EWOULDBLOCK）才回退异步等待。
        // UDP 包要么整包入队要么整包失败，不存在部分写。
        if (Socket->non_blocking())
        {
            const auto Direct = Socket->send_to(Net::buffer(Packet.Payload), Packet.Peer, 0, Error);
            if (!Error)
            {
                if (Direct != Packet.Payload.size())
                {
                    co_return boost::system::errc::make_error_code(boost::system::errc::message_size);
                }
                co_return Error;
            }
            if (Error != Net::error::would_block && Error != Net::error::try_again)
            {
                co_return Error;
            }
        }
        Error.clear();
        co_await Socket->async_send_to(Net::buffer(Packet.Payload), Packet.Peer,
            Net::redirect_error(Net::use_awaitable, Error));
        co_return Error;
    }

    DatagramListener::DatagramListener(Net::any_io_executor Executor)
        : State_(std::make_shared<State>(std::move(Executor)))
    {
    }

    DatagramListener::~DatagramListener() noexcept
    {
        Stop(StopRequest{});
    }

    auto DatagramListener::Start(StartRequest Request)
        -> Net::awaitable<DatagramStartResult>
    {
        return Net::co_spawn(State_->Executor, StartOnExecutor(State_, std::move(Request)),
            Net::use_awaitable);
    }

    auto DatagramListener::StartOnExecutor(std::shared_ptr<State> State, StartRequest Request)
        -> Net::awaitable<DatagramStartResult>
    {
        if (!Request.Demux || !Request.Handler)
        {
            co_return DatagramStartResult{DatagramStartCode::Invalid, {}};
        }
        if (State->IsStopping())
        {
            co_return DatagramStartResult{DatagramStartCode::Closed, {}};
        }
        if (State->Started)
        {
            co_return DatagramStartResult{DatagramStartCode::AlreadyStarted, {}};
        }

        State->Demux = std::move(Request.Demux);
        State->Handler = std::move(Request.Handler);
        State->OnError = std::move(Request.OnError);
        State->OnBatch = std::move(Request.OnBatch);
        boost::system::error_code Error;
        State->Socket.open(Request.Endpoint.protocol(), Error);
        if (!Error)
        {
            State->Socket.non_blocking(true, Error);
            ConfigureDatagramSocketBuffers(State->Socket);
        }
#if !defined(_WIN32)
        if (!Error)
        {
            State->Socket.set_option(Net::socket_base::reuse_address(true), Error);
        }
#endif
        if (!Error)
        {
            State->Socket.bind(Request.Endpoint, Error);
        }
        if (!Error)
        {
            State->BoundEndpoint = State->Socket.local_endpoint(Error);
        }
        if (Error)
        {
            State->LastError = Error;
            boost::system::error_code CloseError;
            State->Socket.close(CloseError);
            co_return DatagramStartResult{DatagramStartCode::BindFailed, Error};
        }
        try
        {
            State->ReceiveSlots = std::make_unique<Detail::ReceiveWindow>();
        }
        catch (...)
        {
            State->LastError = CurrentExceptionError();
            boost::system::error_code CloseError;
            State->Socket.close(CloseError);
            co_return DatagramStartResult{DatagramStartCode::BindFailed, State->LastError};
        }
        State->Started = true;
        State->Ready.store(true, std::memory_order_release);
        State->StartReceives();
        if (State->ReceiveTerminating)
        {
            State->RequestedStop.store(State::StopMode::CloseSocket, std::memory_order_release);
            State->ApplyStop();
            co_return DatagramStartResult{DatagramStartCode::BindFailed, State->LastError};
        }
        State->Bound.store(true, std::memory_order_release);
        co_return DatagramStartResult{DatagramStartCode::Success, {}};
    }

    auto DatagramListener::Stop(StopRequest Request) noexcept
        -> void
    {
        const auto State = State_;
        auto Previous = State->RequestedStop.load(std::memory_order_acquire);
        auto Requested = State::StopMode::Receive;
        if (Request.CloseSocket)
        {
            Requested = State::StopMode::CloseSocket;
        }
        do
        {
            if (Previous >= Requested)
                return;
        }
        while (!State->RequestedStop.compare_exchange_weak(Previous, Requested, std::memory_order_acq_rel));

        State->Ready.store(false, std::memory_order_release);
        try
        {
            Net::dispatch(State->Executor,
                [Weak = std::weak_ptr{State}]
                {
                    if (const auto Owner = Weak.lock())
                    {
                        Owner->ApplyStop();
                        Owner->FinishReceives();
                        Owner->NotifyDrain();
                    }
                });
        }
        catch (...)
        {
            // Drain 在同一 executor 上接手已发布但未能派发的停止请求。
        }
    }

    auto DatagramListener::Drain()
        -> Net::awaitable<DatagramDrainResult>
    {
        return Net::co_spawn(State_->Executor, DrainOnExecutor(State_), Net::use_awaitable);
    }

    auto DatagramListener::DrainOnExecutor(std::shared_ptr<State> State)
        -> Net::awaitable<DatagramDrainResult>
    {
        State->ApplyStop();
        State->FinishReceives();
        while (!State->CanDrain())
        {
            boost::system::error_code Error;
            co_await State->Completion.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                State->NotifyDrain();
                co_return DatagramDrainResult{false, State->PacketsReceived.load(std::memory_order_relaxed)};
            }
            State->ApplyStop();
        }
        State->NotifyDrain();
        co_return DatagramDrainResult{true, State->PacketsReceived.load(std::memory_order_relaxed)};
    }

    auto DatagramListener::LocalEndpoint() const
        -> boost::asio::ip::udp::endpoint
    {
        if (!State_->Bound.load(std::memory_order_acquire) ||
            State_->RequestedStop.load(std::memory_order_acquire) == State::StopMode::CloseSocket)
        {
            return {};
        }
        return State_->BoundEndpoint;
    }

    auto DatagramListener::SharedSocket() const
        -> std::shared_ptr<Net::ip::udp::socket>
    {
        return std::shared_ptr<Net::ip::udp::socket>(State_, &State_->Socket);
    }

    auto DatagramListener::Health() const noexcept
        -> DatagramListenerHealth
    {
        return {State_->Bound.load(std::memory_order_acquire), State_->Ready.load(std::memory_order_acquire),
            State_->IsStopping(), State_->PacketsReceived.load(std::memory_order_relaxed),
            State_->PacketsRejected.load(std::memory_order_relaxed), State_->LastError};
    }

    auto DatagramListener::IsReady() const noexcept
        -> bool
    {
        return State_->Ready.load(std::memory_order_acquire) && !State_->IsStopping();
    }

    auto DatagramListener::IsBound() const noexcept
        -> bool
    {
        return State_->Bound.load(std::memory_order_acquire);
    }

    auto DatagramListener::ReportPacketError(const std::shared_ptr<State>& StateValue,
        const boost::system::error_code Error) noexcept
        -> void
    {
        StateValue->PacketsRejected.fetch_add(1, std::memory_order_relaxed);
        StateValue->ReportReceiveError(Error);
    }

    auto DatagramListener::SharedSender() const
        -> std::shared_ptr<Prism::Contract::QuicDatagramSender>
    {
        return std::static_pointer_cast<Prism::Contract::QuicDatagramSender>(State_);
    }

} // namespace Prism::Boundary
