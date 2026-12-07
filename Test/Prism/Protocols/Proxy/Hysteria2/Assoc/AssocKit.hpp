/**
 * @file AssocKit.hpp
 * @brief Hysteria2 会话测试使用的有界 association 服务。
 */
#pragma once

#include <Prism/Contracts/Packet/Association.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Transport/Quic/PacketLink.hpp>

#include <boost/asio/error.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Testing::Hysteria2
{
    namespace Net = boost::asio;

    /** @brief 提供关联解析、发送和排空的测试钩子。 */
    struct AssociationProbe final
    {
        /** @brief 在 factory 解析目标前同步调用的钩子。 */
        std::function<void()> OnResolve;

        /**
         * @brief 在发送前等待的可取消测试门控。
         * @param 1 当前关联的测试序号。
         * @param 2 已复制并持有的待发送负载。
         * @return 等待结束交付 true 时继续发送，false 时报告 Canceled。
         */
        std::function<Net::awaitable<bool>(std::size_t, std::vector<std::uint8_t>)> BeforeSend;

        /** @brief 在关闭和失败检查前同步调用的发送钩子。 */
        std::function<void()> OnSend;

        /**
         * @brief 在关联关闭且活动操作归零后排空前可等待的测试门控。
         * @return 等待结束表示排空门控已完成。
         */
        std::function<Net::awaitable<void>()> BeforeDrain;

        /** @brief 成功排空后同步调用的钩子。 */
        std::function<void()> OnDrained;

        /**
         * @brief 将待发送负载转换为回复负载的测试钩子。
         * @param 1 已复制的待发送负载。
         * @return 入队并交给接收操作的回复负载。
         */
        std::function<std::vector<std::uint8_t>(std::span<const std::uint8_t>)> Reply;

        /** @brief 已由 factory 打开的关联数。 */
        std::size_t Opened{0};

        /** @brief 首次成功关闭的关联数。 */
        std::size_t Closed{0};

        /** @brief 成功完成排空的关联数。 */
        std::size_t Drained{0};

        /** @brief 当前正在执行的关联操作数。 */
        std::size_t Active{0};

        /** @brief 尚需模拟的关闭失败次数。 */
        std::size_t CloseFailures{0};

        /** @brief 尚需模拟的 WouldBlock 排空失败次数。 */
        std::size_t DrainFailures{0};

        /** @brief 已调用的排空次数。 */
        std::size_t DrainAttempts{0};

        /** @brief 模拟关闭失败时返回的错误。 */
        Prism::Fault::Failure CloseFailure{Prism::Fault::Code::IoError};

        /** @brief 发送失败时返回错误；默认成功时为空。 */
        Prism::Fault::Failure SendFailure{};
    };

    /** @brief 提供可观察行为的数据报测试关联。 */
    class Association final : public Prism::Contract::DatagramAssoc
    {
        /** @brief 保存测试关联的回复来源和负载。 */
        struct ReplyValue final
        {
            /** @brief 调用 Send 时指定的回复来源地址。 */
            Net::ip::udp::endpoint Source;

            /** @brief 拥有型回复负载。 */
            std::vector<std::uint8_t> Payload;
        };

        /** @brief 在作用域内统计测试关联的活动操作。 */
        struct Operation final
        {
            /**
             * @brief 增加探针和关联的活动计数。
             * @param Value 本操作共享持有的探针。
             * @param Count 本关联的活动计数引用。
             */
            Operation(std::shared_ptr<AssociationProbe> Value, std::size_t& Count)
                : Probe(std::move(Value)), Active(Count)
            {
                ++Probe->Active;
                ++Active;
            }

            /** @brief 在操作退出时减少探针和关联的活动计数。 */
            ~Operation()
            {
                --Probe->Active;
                --Active;
            }

            /** @brief 操作期间保持有效的探针。 */
            std::shared_ptr<AssociationProbe> Probe;

            /** @brief 指向所属关联活动计数的引用。 */
            std::size_t& Active;
        };

        /** @brief 按地址族承载拥有型回复的有界通道。 */
        using Queue = Net::experimental::channel<void(boost::system::error_code, ReplyValue)>;

    public:
        /**
         * @brief 创建带探针和双地址族回复队列的测试关联。
         * @param ExecutorValue 异步操作和回复队列使用的执行器。
         * @param ProbeValue 关联生命周期内共享持有的测试探针。
         * @param IndexValue 从零递增的关联测试序号。
         */
        Association(Net::any_io_executor ExecutorValue, std::shared_ptr<AssociationProbe> ProbeValue,
            std::size_t IndexValue)
            : Executor_(std::move(ExecutorValue)), Probe_(std::move(ProbeValue)), Index_(IndexValue),
              V4_(Executor_, 16), V6_(Executor_, 16)
        {
        }

        /**
         * @brief 取得关联使用的执行器。
         * @return 执行器的类型擦除副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        /**
         * @brief 复制负载、执行发送钩子并登记测试回复。
         * @param Target 提供给接收结果的回复来源地址。
         * @param Payload 发送前复制并持有的负载视图。
         * @return 等待发送钩子、关闭检查和回复入队结束；成功返回输入字节数，失败返回 Canceled、模拟错误或 ResourceUnavailable。
         */
        [[nodiscard]] auto Send(Net::ip::udp::endpoint Target, std::span<const std::uint8_t> Payload)
            -> Net::awaitable<Prism::Contract::DatagramSendResult> override
        {
            Operation Active(Probe_, Active_);
            std::vector<std::uint8_t> Owned(Payload.begin(), Payload.end());
            if (Probe_->BeforeSend)
            {
                const auto Ready = co_await Probe_->BeforeSend(Index_, Owned);
                if (!Ready)
                    co_return Prism::Contract::DatagramSendResult{0, {Prism::Fault::Code::Canceled}};
            }
            if (Closing_)
                co_return Prism::Contract::DatagramSendResult{0, {Prism::Fault::Code::Canceled}};
            if (Probe_->OnSend)
                Probe_->OnSend();
            if (Probe_->SendFailure.Failed())
                co_return Prism::Contract::DatagramSendResult{0, Probe_->SendFailure};
            std::vector<std::uint8_t> Reply;
            if (Probe_->Reply)
            {
                Reply = Probe_->Reply(Owned);
            }
            else
            {
                Reply = std::move(Owned);
            }
            auto* QueueValue = &V4_;
            if (Target.address().is_v6())
            {
                QueueValue = &V6_;
            }
            if (!QueueValue->try_send(boost::system::error_code{}, ReplyValue{Target, std::move(Reply)}))
                co_return Prism::Contract::DatagramSendResult{0, {Prism::Fault::Code::ResourceUnavailable}};
            co_return Prism::Contract::DatagramSendResult{Payload.size(), {}};
        }

        /**
         * @brief 从指定地址族队列接收并复制一条回复。
         * @param Family 选择 IPv4 或 IPv6 回复队列。
         * @param Buffer 接收复制目标，借用至等待结束且容量须容纳回复。
         * @return 等待回复到达；成功返回字节数和来源，通道错误报告 Canceled，容量不足报告 OversizedMsg。
         */
        [[nodiscard]] auto Receive(Prism::Contract::DatagramAddressFamily Family,
            std::span<std::uint8_t> Buffer)
            -> Net::awaitable<Prism::Contract::DatagramReceiveResult> override
        {
            Operation Active(Probe_, Active_);
            auto* QueueValue = &V4_;
            if (Family == Prism::Contract::DatagramAddressFamily::Ipv6)
            {
                QueueValue = &V6_;
            }
            boost::system::error_code Error;
            auto Reply = co_await QueueValue->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return Prism::Contract::DatagramReceiveResult{.Failure = {Prism::Fault::Code::Canceled}};
            if (Reply.Payload.size() > Buffer.size())
                co_return Prism::Contract::DatagramReceiveResult{
                    .Failure = {Prism::Fault::Code::OversizedMsg}};
            std::copy(Reply.Payload.begin(), Reply.Payload.end(), Buffer.begin());
            co_return Prism::Contract::DatagramReceiveResult{Reply.Payload.size(), Reply.Source, {}};
        }

        /**
         * @brief 从指定地址族队列取得拥有型数据包。
         * @param Family 选择 IPv4 或 IPv6 回复队列。
         * @param Scratch 至少达到 ReceiveBufferBytes 的临时缓冲，借用至等待结束。
         * @return 等待回复到达；成功返回拥有型负载和来源，参数或通道错误返回对应失败。
         */
        [[nodiscard]] auto ReceivePacket(Prism::Contract::DatagramAddressFamily Family,
            std::span<std::uint8_t> Scratch)
            -> Net::awaitable<Prism::Contract::DatagramPacketResult> override
        {
            Operation Active(Probe_, Active_);
            if (Scratch.size() < Prism::Contract::DatagramAssoc::ReceiveBufferBytes)
                co_return Prism::Contract::DatagramPacketResult{
                    .Failure = {Prism::Fault::Code::InvalidArgument}};
            auto* QueueValue = &V4_;
            if (Family == Prism::Contract::DatagramAddressFamily::Ipv6)
            {
                QueueValue = &V6_;
            }
            boost::system::error_code Error;
            auto Reply = co_await QueueValue->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return Prism::Contract::DatagramPacketResult{.Failure = {Prism::Fault::Code::Canceled}};
            if (Reply.Payload.size() > Scratch.size())
                co_return Prism::Contract::DatagramPacketResult{
                    .Failure = {Prism::Fault::Code::OversizedMsg}};
            co_return Prism::Contract::DatagramPacketResult{std::move(Reply.Payload), std::move(Reply.Source),
                {}};
        }

        /**
         * @brief 模拟关闭并关闭两个回复队列。
         * @return 成功表示关闭已完成或已幂等关闭；可按探针返回模拟错误。
         */
        [[nodiscard]] auto Close() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            if (Probe_->CloseFailures != 0)
            {
                --Probe_->CloseFailures;
                return std::unexpected(Probe_->CloseFailure);
            }
            if (!Closing_)
            {
                Closing_ = true;
                ++Probe_->Closed;
                V4_.close();
                V6_.close();
            }
            return {};
        }

        /**
         * @brief 在关闭且无活动操作后等待并完成一次测试排空。
         * @return 等待门控和回调结束；未关闭或仍有活动操作返回 Blocked，模拟重试返回 WouldBlock。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            ++Probe_->DrainAttempts;
            if (!Closing_)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            if (Active_ != 0)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            if (Probe_->DrainFailures != 0U)
            {
                --Probe_->DrainFailures;
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            }
            if (Probe_->BeforeDrain)
                co_await Probe_->BeforeDrain();
            ++Probe_->Drained;
            if (Probe_->OnDrained)
                Probe_->OnDrained();
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

    private:
        /** @brief 关联异步操作使用的执行器。 */
        Net::any_io_executor Executor_;

        /** @brief 关联生命周期内共享持有的测试探针。 */
        std::shared_ptr<AssociationProbe> Probe_;

        /** @brief factory 分配的关联测试序号。 */
        std::size_t Index_;

        /** @brief 容量为 16 的 IPv4 回复队列。 */
        Queue V4_;

        /** @brief 容量为 16 的 IPv6 回复队列。 */
        Queue V6_;

        /** @brief 当前未退出的关联操作数。 */
        std::size_t Active_{0};

        /** @brief 是否已首次成功关闭。 */
        bool Closing_{false};
    };

    /** @brief 创建带探针的数据报测试关联。 */
    class AssociationFactory final : public Prism::Contract::DatagramAssociationFactory
    {
    public:
        /**
         * @brief 创建共享测试探针的 factory。
         * @param Value factory 生命周期内共享持有的探针。
         */
        explicit AssociationFactory(std::shared_ptr<AssociationProbe> Value) : Probe_(std::move(Value))
        {
        }

        /**
         * @brief 创建带递增序号和共享探针的数据报测试关联。
         * @param Executor 新关联使用的执行器。
         * @param 2 未使用的数据报关联限制。
         * @return 成功时返回拥有型测试关联；当前实现无失败分支。
         */
        [[nodiscard]] auto Open(Net::any_io_executor Executor, Prism::Contract::DatagramAssociationLimits)
            -> std::expected<std::unique_ptr<Prism::Contract::DatagramAssoc>, Prism::Fault::Failure> override
        {
            const auto Index = Probe_->Opened++;
            return std::unique_ptr<Prism::Contract::DatagramAssoc>(
                std::make_unique<Association>(std::move(Executor), Probe_, Index));
        }

        /**
         * @brief 执行解析钩子并返回固定回环目标。
         * @param Target 提供测试端口的目标。
         * @return 等待同步钩子结束并以 Target.Port 返回 IPv4 回环地址。
         */
        [[nodiscard]] auto Resolve(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>> override
        {
            if (Probe_->OnResolve)
                Probe_->OnResolve();
            co_return Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), Target.Port);
        }

    private:
        /** @brief factory 生命周期内共享持有的测试探针。 */
        std::shared_ptr<AssociationProbe> Probe_;
    };

    /** @brief 配置数据报读取测试的输入与终态。 */
    struct DatagramReadPlan final
    {
        std::vector<std::byte> Datagram;
        std::error_code Terminal;
        bool InitiallyClosed{false};
        std::vector<std::byte> SecondDatagram;
    };

    /** @brief 按预设数据报和终态运行的测试提供者。 */
    class PlannedDatagramProvider final : public Prism::Quic::DatagramProvider
    {
    public:
        PlannedDatagramProvider(Net::any_io_executor Executor, DatagramReadPlan Plan)
            : Executor_(std::move(Executor)), Datagram_(std::move(Plan.Datagram)),
              SecondDatagram_(std::move(Plan.SecondDatagram)), Terminal_(Plan.Terminal),
              Closed_(Plan.InitiallyClosed)
        {
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto Receive(const std::span<std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t> override
        {
            ++ReceiveCalls_;
            LastReceiveCapacity_ = Buffer.size();
            ErrorCode.clear();
            if (Delivered_)
            {
                if (!SecondDelivered_ && !SecondDatagram_.empty())
                {
                    ++DataReceiveCalls_;
                    const auto Count = (std::min)(Buffer.size(), SecondDatagram_.size());
                    std::copy_n(SecondDatagram_.begin(), Count, Buffer.begin());
                    SecondDelivered_ = true;
                    if (!Closed_)
                        ErrorCode = Terminal_;
                    co_return Count;
                }
                if (Closed_)
                {
                    ++ClosedReceiveCalls_;
                    ErrorCode = Prism::make_error_code(Prism::Error::BrokenPipe);
                }
                co_return 0U;
            }
            const auto Count = (std::min)(Buffer.size(), Datagram_.size());
            ++DataReceiveCalls_;
            std::copy_n(Datagram_.begin(), Count, Buffer.begin());
            Delivered_ = true;
            if (!Closed_ && SecondDatagram_.empty())
                ErrorCode = Terminal_;
            co_return Count;
        }

        [[nodiscard]] auto Send(const std::span<const std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t> override
        {
            ++SendCalls_;
            ErrorCode.clear();
            if (SendFailure_)
            {
                ErrorCode = SendFailure_;
                co_return 0U;
            }
            if (RejectSends_ || Closed_)
            {
                ErrorCode = Prism::make_error_code(Prism::Error::BrokenPipe);
                co_return 0U;
            }
            Sends_.emplace_back(Buffer.begin(), Buffer.end());
            if (OnSend_)
                OnSend_();
            co_return Buffer.size();
        }

        auto Close()
            -> void override
        {
            ++CloseCalls_;
            Closed_ = true;
        }

        auto Cancel()
            -> void override
        {
            ++CancelCalls_;
        }

        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override
        {
            return Closed_;
        }

        std::size_t ReceiveCalls_{0U};
        std::size_t DataReceiveCalls_{0U};
        std::size_t ClosedReceiveCalls_{0U};
        std::size_t LastReceiveCapacity_{0U};
        std::size_t SendCalls_{0U};
        std::size_t CloseCalls_{0U};
        std::size_t CancelCalls_{0U};
        std::vector<std::vector<std::byte>> Sends_;
        std::function<void()> OnSend_;
        std::error_code SendFailure_;
        bool RejectSends_{false};

    private:
        Net::any_io_executor Executor_;
        std::vector<std::byte> Datagram_;
        std::vector<std::byte> SecondDatagram_;
        std::error_code Terminal_;
        bool Delivered_{false};
        bool SecondDelivered_{false};
        bool Closed_{false};
    };
} // namespace Prism::Testing::Hysteria2
