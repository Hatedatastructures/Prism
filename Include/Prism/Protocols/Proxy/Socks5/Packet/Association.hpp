/**
 * @file Association.hpp
 * @brief SOCKS5 UDP ASSOCIATE 服务端数据面。
 * @note 使用 UDP socket 转发载荷，并通过 TCP 控制连接管理关联。
 */

#pragma once
#include <Prism/Contracts/Services/PayloadBudget.hpp>
#include <Prism/Contracts/Packet/Session.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Infra/Lifecycle/Task/State.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Protocols/Common/Packet/Observer.hpp>
#include <Prism/Protocols/Common/Packet/OperationDeadline.hpp>
#include <Prism/Protocols/Proxy/Socks5/Address.hpp>
#include <Prism/Protocols/Proxy/Socks5/Messages.hpp>
#include <Prism/Protocols/Proxy/Socks5/Packet/AssociationGate.hpp>
#include <Prism/Protocols/Proxy/Socks5/Packet/Retirement.hpp>
#include <Prism/Protocols/Proxy/Socks5/Session/Session.hpp>
#include <Prism/Protocols/Proxy/Socks5/Types.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

namespace Prism::Socks5
{

    namespace Net = boost::asio;

    /**
     * @struct UdpAssocOptions
     * @brief UDP 关联数据面选项
     */
    struct UdpAssocOptions
    {
        /** @brief 空闲超时；不大于零时禁用超时回收。 */
        std::chrono::milliseconds IdleTimeout{std::chrono::seconds(60)};
        /** @brief 目标解析回调；为空时仅接受 IPv4 或 IPv6 地址。 */
        std::function<Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>>(
            const Address&)>
            Resolve{};
        /** @brief owning 流量统计 sink；为空时不统计。 */
        std::shared_ptr<Prism::Foundation::FlowSink> Traffic{};
        /** @brief 关联运行任务使用的生命周期身份。 */
        Prism::Lifecycle::TaskIdentity TaskIdentity{};
        /** @brief 用于流量观察的账户标识。 */
        Prism::AccountId AccountId{};
        /** @brief 在已认证账户下共享的传输额度。 */
        Prism::Contract::PayloadAccess Budget{};
        /** @brief 首个有效包的实际目标（供会话请求日志使用）。 */
        std::function<void(const Address&)> OnFirstTarget{};
        /** @brief 关联结束时接收包和流量汇总的可选回调。 */
        std::function<void(const Prism::Protocols::DatagramSummary&)> OnSessionEnd{};
    };

    /**
     * @class UdpAssoc
     * @brief SOCKS5 UDP ASSOCIATE 数据面服务
     * @note 关闭请求与实际退休分离；通过 Activity()->Drain() 等待结果。
     */
    class UdpAssoc : public Prism::Contract::DatagramSession, public std::enable_shared_from_this<UdpAssoc>
    {
    public:
        /**
         * @brief 创建关联的执行域、退休 owner 和绑定 gate。
         * @param Executor 创建关联串行执行域所用的执行器。
         * @param Tcp 按值接收的已握手 TCP 控制连接共享句柄。
         * @param Options 按值接收的数据面选项。
         */
        UdpAssoc(Net::any_io_executor Executor, std::shared_ptr<Conn<>> Tcp, UdpAssocOptions Options);

        /**
         * @brief 通过唯一 bind gate 共享 BND 写入与 typed 结果。
         * @return 等待绑定和应答尝试结束，返回 BND wire 字节数或协议码、Native cause 与 partial progress。
         * @note 每个调用在 gate 内持 operation reservation 至真实退栈。
         */
        [[nodiscard]] auto BindAndReply()
            -> Net::awaitable<ReplyResult<std::size_t>>;

        /**
         * @brief 获取 BND 端点（BindAndReply 成功后有效）
         * @return 本地 UDP 端点
         */
        [[nodiscard]] auto BindEndpoint() const
            -> Net::ip::udp::endpoint
        {
            return BindGate_->LocalEndpoint();
        }

        /**
         * @brief 获取已解析的有效客户端包数量。
         * @return 当前累计的包个数。
         */
        [[nodiscard]] auto DatagramCount() const noexcept
            -> std::size_t
        {
            return DatagramCount_;
        }

        /**
         * @brief 获取计入统计的客户端到上游载荷总量。
         * @return 当前累计的载荷字节数。
         */
        [[nodiscard]] auto SentBytes() const noexcept
            -> std::size_t
        {
            return SentBytes_;
        }

        /**
         * @brief 获取已成功回送客户端的上游载荷总量。
         * @return 当前累计的载荷字节数。
         */
        [[nodiscard]] auto ReceivedBytes() const noexcept
            -> std::size_t
        {
            return RecvBytes_;
        }

        /**
         * @brief 在控制流执行器上运行一次数据面。
         * @return 等待转发及本轮退休结束；成功表示已退休，失败时返回错误。
         * @note 取消传播到目标解析及 I/O；重复运行返回 InvalidArgument。
         */
        [[nodiscard]] auto Run()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override;

        /**
         * @brief 返回拥有 TCP 各层及 UDP 操作预约的真实关闭与退栈能力。
         * @return 与关联共享的退休活动对象。
         */
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::TransportAction> override;

        /** @brief 可跨线程请求取消；最终错误和完成由 Activity()->Drain() 返回。 */
        auto Cancel() noexcept
            -> void override;

    private:
        /**
         * @brief 完成绑定应答后运行数据面。
         * @return 等待绑定或数据面结束，返回相应结果代码。
         */
        auto Execute()
            -> Net::awaitable<Prism::Fault::Code>;

    private:
        /**
         * @brief 并发等待转发循环与 TCP 控制连接守护。
         * @return 等待其中一路结束，返回该路结果代码。
         */
        [[nodiscard]] auto RunCore()
            -> Net::awaitable<Prism::Fault::Code>;

    public:
        /** @brief 可跨线程请求原 executor 关闭；错误与真实退栈由 Activity()->Drain() 交付。 */
        auto Close() noexcept
            -> void override;

    private:
        /** @brief 为退休过程固定关联所有者并登记结束回调。 */
        auto PinRetirementOwner() const noexcept
            -> void;

        /**
         * @brief 请求关联关闭或取消及后续退休。
         * @param Cancelled 为 true 时请求取消，否则请求关闭。
         */
        auto RequestRetirement(const bool Cancelled = false) noexcept
            -> void;

        /** @brief 至多一次完成流量观察并回调会话汇总。 */
        auto Report() noexcept
            -> void;

        /** @brief 尚未请求关闭时按取消路径请求退休。 */
        auto RequestCancellationRetirement() noexcept
            -> void;

        /**
         * @brief 映射原生错误并记录非取消错误。
         * @param ErrorCode 待映射的原生错误。
         * @return 对应的 Prism 错误码。
         */
        [[nodiscard]] auto ObserveNativeError(const boost::system::error_code& ErrorCode) noexcept
            -> Prism::Fault::Code;

    private:
        /** @brief 借用 UDP 关联接收操作所需的套接字、定时器和状态。 */
        struct ReceiveOptions
        {
            /** @brief 借用的 UDP 接收套接字。 */
            Net::ip::udp::socket& Socket;
            /** @brief 借用的空闲计时器。 */
            Net::steady_timer& Idle;
            /** @brief 借用至接收结束的输出缓冲。 */
            std::span<std::byte> Buffer;
            /** @brief 接收包来源端点的输出位置。 */
            Net::ip::udp::endpoint& Endpoint;
            /** @brief 接收原生错误的输出位置。 */
            boost::system::error_code& Error;
        };

        /** @brief 借用接收窗口中的有效包及其源端点。 */
        struct AcceptedDatagram final
        {
            /** @brief 从客户端包解析出的目标地址。 */
            Address Target;
            /** @brief 借用接收窗口中的包载荷。 */
            std::span<const std::uint8_t> Payload;
            /** @brief 发送该包的客户端端点。 */
            Net::ip::udp::endpoint Peer;
        };

        /** @brief 保存 UDP 回复构建所需的负载视图和帧缓冲。 */
        struct ReplyWorkspace final
        {
            /** @brief 接收上游回复载荷的借用缓冲。 */
            std::span<std::byte> Payload;
            /** @brief 持有发往客户端的构建回复。 */
            std::vector<std::uint8_t> Wire;
        };

        /** @brief 保存 UDP 全双工收发循环之间共享的同 strand 状态。 */
        struct DuplexState final
        {
            /** @brief 构造共享全双工状态。 */
            explicit DuplexState(const Net::any_io_executor& Executor)
                : EgressReady{Net::experimental::channel<void(boost::system::error_code)>(Executor, 1U),
                      Net::experimental::channel<void(boost::system::error_code)>(Executor, 1U)},
                  LastActivity(std::chrono::steady_clock::now())
            {
            }

            /** @brief 最近一次有效入站客户端端点，供回包发送。 */
            std::optional<Net::ip::udp::endpoint> ClientPeer;
            /** @brief 允许回包的出站目标集合，防止伪造 UDP 注入。 */
            std::vector<Net::ip::udp::endpoint> AllowedTargets;
            /** @brief 分别通知 IPv4 与 IPv6 出站接收协程 socket 已就绪的通道。 */
            std::array<Net::experimental::channel<void(boost::system::error_code)>, 2> EgressReady;
            /** @brief 各地址族出站 socket 是否已完成首次发送并进入接收就绪态。 */
            std::array<bool, 2> EgressActive{};
            /** @brief 最近一次收发活动时间，用于空闲超时判定。 */
            std::chrono::steady_clock::time_point LastActivity;
        };

        /**
         * @brief 并发运行客户端入站转发、上游回包转发与空闲守护的全双工循环。
         * @return 等待循环结束后返回结果代码。
         * @note 超时或关闭会结束循环；TCP 控制通道由另一个协程守护。
         */
        [[nodiscard]] auto FrameLoop()
            -> Net::awaitable<Prism::Fault::Code>;

        /**
         * @brief 持续读取客户端 UDP 包并异步转发至目标，不阻塞等待回包。
         * @param State 借用至全双工循环结束的共享状态。
         * @return 等待入站循环结束后返回结果代码。
         */
        [[nodiscard]] auto RunIngressPump(DuplexState& State)
            -> Net::awaitable<Prism::Fault::Code>;

        /**
         * @brief 持续接收指定地址族的上游 UDP 回包并转发给客户端。
         * @param State 借用至全双工循环结束的共享状态。
         * @param FamilyIndex 出站地址族索引（0 为 IPv4，1 为 IPv6）。
         * @return 等待出站循环结束后返回结果代码。
         */
        [[nodiscard]] auto RunEgressPump(DuplexState& State, std::size_t FamilyIndex)
            -> Net::awaitable<Prism::Fault::Code>;

        /**
         * @brief 监测关联空闲超时并在超时时优雅结束全双工循环。
         * @param State 借用至全双工循环结束的共享状态。
         * @return 空闲超时返回 Success，取消返回 Canceled。
         */
        [[nodiscard]] auto WatchIdle(const DuplexState& State)
            -> Net::awaitable<Prism::Fault::Code>;

        /**
         * @brief 将单条解析后的客户端 UDP 包转发至上游。
         * @param Packet 借用的目标、载荷和客户端端点。
         * @param State 借用至全双工循环结束的共享状态。
         * @return 转发成功返回 Success，失败返回对应错误码。
         */
        [[nodiscard]] auto ForwardIngress(const AcceptedDatagram& Packet, DuplexState& State)
            -> Net::awaitable<Prism::Fault::Code>;

        /**
         * @brief 单次网络接收（与空闲定时器竞速）
         * @param Options 借用的 socket、缓冲区、定时器和输出状态，保持有效至协程完成。
         * @return 等待接收或空闲超时；有值时为接收字节数，仍须检查 Options.Error；
         *         无值表示超时或无定时器时接收失败。
         * @note IdleTimeout 不大于零时禁用超时。
         */
        [[nodiscard]] auto RecvGuarded(ReceiveOptions Options)
            -> Net::awaitable<std::optional<std::size_t>>;

        /**
         * @brief 等待控制连接的首次读取并请求结束关联。
         * @return 等待读取结束后返回结果代码；取消时返回 Canceled。
         */
        [[nodiscard]] auto TcpWatch()
            -> Net::awaitable<Prism::Fault::Code>;

        /**
         * @brief 解析目标地址为 UDP 端点
         * @param Target 帧内目标地址，保持有效至协程完成。
         * @return 等待解析结束；成功返回端点，失败返回错误。
         */
        [[nodiscard]] auto ResolveTarget(const Address& Target)
            -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>>;

        /** @brief 执行器。 */
        Net::any_io_executor Ex_;
        /** @brief TCP 全层、UDP socket 与 Run 退役 owner。 */
        std::shared_ptr<UdpRetire> Retirement_;
        /** @brief 一次性 bind/reply 与 waiter 结果 owner。 */
        std::shared_ptr<AssocGate> BindGate_;
        /** @brief 数据面选项。 */
        UdpAssocOptions Opts_;
        /** @brief 关联的流量统计与完成观察。 */
        Prism::Foundation::TrafficObservation Observation_;
        /** @brief 客户端→上游载荷字节（up 口径，对齐 relay）。 */
        std::size_t SentBytes_{0};
        /** @brief 上游→客户端载荷字节（down 口径，对齐 relay）。 */
        std::size_t RecvBytes_{0};
        /** @brief 已解析的有效客户端包数。 */
        std::size_t DatagramCount_{0};
        /** @brief 是否已报告首个有效目标。 */
        bool FirstTargetReported_{false};
        /** @brief 观察和会话结束回调只允许一次。 */
        bool Reported_{false};
    };

} // namespace Prism::Socks5
