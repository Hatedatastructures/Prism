/** @file AssocHelp.hpp @brief TUIC 测试使用的可观察持久 association。 */
#pragma once

#include <Prism/Contract/Services/Datagram/DgramAssoc.hpp>

#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Testing::TuicAssociation
{
    namespace Net = boost::asio;

    /**
     * @brief 按接收字节选择回复发送者槽位。
     * @param Byte 收到的单字节请求。
     * @return 0xB1 返回一，其余已知请求返回零。
     */
    [[nodiscard]] inline auto SelectReceiveSlot(const std::uint8_t Byte)
        -> std::size_t
    {
        if (Byte == 0xB1U)
        {
            return 1U;
        }
        return 0U;
    }

    /**
     * @brief 按关联标识选择接收结果槽位。
     * @param AssocId 收到的关联标识。
     * @param FirstId 第一个槽位对应的标识。
     * @return 标识等于首标识时返回零，否则返回一。
     */
    [[nodiscard]] inline auto SelectAssociationIndex(
        const std::uint16_t AssocId,
        const std::uint16_t FirstId)
        -> std::size_t
    {
        if (AssocId == FirstId)
        {
            return 0U;
        }
        return 1U;
    }

    /**
     * @brief 按槽位选择回复载荷标记。
     * @param Slot 已识别的回复槽位。
     * @return 零槽返回 0xA1，其余返回 0xB1。
     */
    [[nodiscard]] inline auto SelectSlotPayload(const std::size_t Slot)
        -> std::uint8_t
    {
        if (Slot == 0U)
        {
            return 0xA1U;
        }
        return 0xB1U;
    }

    /**
     * @brief 按回复字节选择关联标识。
     * @param Byte 回复载荷中的单字节标记。
     * @return 0xB1 返回 22，其余返回 11。
     */
    [[nodiscard]] inline auto SelectAssociationId(const std::uint8_t Byte)
        -> std::uint16_t
    {
        if (Byte == 0xB1U)
        {
            return 22U;
        }
        return 11U;
    }

    /**
     * @brief 按回复字节选择目标端口。
     * @param Byte 回复载荷中的单字节标记。
     * @param Ports 依次为 First、Second 和 Other 的端口数组。
     * @return 与回复标记对应的端口。
     */
    [[nodiscard]] inline auto SelectAssociationPort(
        const std::uint8_t Byte,
        const std::array<std::uint16_t, 3> &Ports)
        -> std::uint16_t
    {
        if (Byte == 0xF1U)
        {
            return Ports[2];
        }
        if (Byte == 0xA2U)
        {
            return Ports[1];
        }
        return Ports[0];
    }

    /** @brief 测试 association 接收队列中的回包。 */
    struct Reply final
    {
        /** @brief 模拟回复的来源地址。 */
        Net::ip::udp::endpoint Source;
        /** @brief 模拟回复拥有的载荷。 */
        std::vector<std::uint8_t> Payload;
    };

    /** @brief 配置模拟 association 的行为并记录调用。 */
    struct Probe final
    {
        /** @brief 发送前异步检查载荷副本；返回 false 时模拟取消。 */
        std::function<Net::awaitable<bool>(std::vector<std::uint8_t>)> BeforeSend;
        /** @brief 同步观察目标和载荷；载荷视图仅在回调期间有效。 */
        std::function<void(Net::ip::udp::endpoint, std::span<const std::uint8_t>)> OnSend;
        /** @brief 排空成功后的同步通知。 */
        std::function<void()> OnDrained;
        /** @brief 开始模拟接收时的同步通知。 */
        std::function<void()> OnReceive;
        /** @brief 每次尝试关闭时调用。 */
        std::function<void()> OnCloseAttempt;
        /** @brief 首次成功关闭时调用。 */
        std::function<void()> OnClosed;
        /** @brief 同步生成回复；未设置时按原目标和载荷回显。 */
        std::function<std::vector<Reply>(Net::ip::udp::endpoint, std::span<const std::uint8_t>)> MakeReplies;
        /** @brief Factory::Resolve 返回的固定 IP 地址。 */
        Net::ip::address Resolved{Net::ip::make_address("203.0.113.7")};
        /** @brief Factory 成功打开 association 的次数。 */
        std::size_t Opened{0};
        /** @brief 首次成功关闭 association 的次数。 */
        std::size_t Closed{0};
        /** @brief Drain 成功返回的次数。 */
        std::size_t Drained{0};
        /** @brief 跨测试 probe 当前登记的活动操作数。 */
        std::size_t Active{0};
        /** @brief 关闭前还需注入的失败次数。 */
        std::size_t CloseFailures{0};
        /** @brief 是否忽略 Receive 和 ReceivePacket 的取消状态。 */
        bool IgnoreReceiveCancellation{false};
        /** @brief CloseFailures 非零时返回的失败。 */
        Prism::Fault::Failure CloseFailure{Prism::Fault::Code::IoError};
        /** @brief 非空时 Receive 和 ReceivePacket 直接返回的失败。 */
        Prism::Fault::Failure ReceiveFailure{};
        /** @brief Factory::Open 记录的 association 执行器。 */
        std::vector<Net::any_io_executor> Executors;
    };

    /** @brief 通过测试探针和队列模拟持久数据报 association。 */
    class Association final : public Prism::Contract::DgramAssoc
    {
        /** @brief 在测试操作期间统计活动操作数。 */
        struct Operation final
        {
            /**
             * @brief 登记一次测试操作。
             * @param Value 非空探针状态。
             * @param Count association 的 borrowed 本地活动计数。
             */
            Operation(std::shared_ptr<Probe> Value, std::size_t& Count)
                : Shared(std::move(Value)), Active(Count)
            {
                ++Shared->Active;
                ++Active;
            }

            /** @brief 同时递减探针和 association 的活动计数。 */
            ~Operation()
            {
                --Shared->Active;
                --Active;
            }

            /** @brief 操作期间共享持有的测试探针。 */
            std::shared_ptr<Probe> Shared;
            /** @brief Association 本地活动计数引用，预约期间保持有效。 */
            std::size_t& Active;
        };

        /** @brief 按地址族传递拥有型回复的有界通道。 */
        using Queue = Net::experimental::channel<void(boost::system::error_code, Reply)>;

    public:
        /**
         * @brief 创建绑定探针与双地址族回复队列的 association。
         * @param Executor 通道操作使用的执行器。
         * @param Value 共享持有的测试探针。
         */
        Association(Net::any_io_executor Executor, std::shared_ptr<Probe> Value)
            : Executor_(std::move(Executor)), Probe_(std::move(Value)), V4_(Executor_, 32), V6_(Executor_, 32)
        {
        }

        /**
         * @brief 获取 association 执行器。
         * @return 构造时保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        /**
         * @brief 模拟一次数据报发送并排队回复。
         * @param Target 本次目标地址，按值传入。
         * @param Payload 借用的发送载荷，须保持有效且不变至异步操作结束。
         * @return 等待探针、关闭检查和回复入队结束；成功返回原载荷长度。
         * @note 门控返回 false、关闭中或入队失败时返回 Canceled 或 ResourceUnavailable。
         */
        [[nodiscard]] auto Send(Net::ip::udp::endpoint Target, std::span<const std::uint8_t> Payload)
            -> Net::awaitable<Prism::Contract::DatagramSendResult> override
        {
            Operation Active(Probe_, Active_);
            std::vector<std::uint8_t> Owned(Payload.begin(), Payload.end());
            if (Probe_->BeforeSend && !(co_await Probe_->BeforeSend(Owned)))
                co_return Prism::Contract::DatagramSendResult{0, {Prism::Fault::Code::Canceled}};
            if (Closing_)
                co_return Prism::Contract::DatagramSendResult{0, {Prism::Fault::Code::Canceled}};
            if (Probe_->OnSend)
                Probe_->OnSend(Target, Owned);
            std::vector<Reply> Replies;
            if (Probe_->MakeReplies)
            {
                Replies = Probe_->MakeReplies(Target, Owned);
            }
            else
            {
                Replies = std::vector<Reply>{{Target, std::move(Owned)}};
            }
            for (auto& Value : Replies)
            {
                auto* QueueValue = &V4_;
                if (Value.Source.address().is_v6())
                {
                    QueueValue = &V6_;
                }
                if (!QueueValue->try_send(boost::system::error_code{}, std::move(Value)))
                    co_return Prism::Contract::DatagramSendResult{0,
                        {Prism::Fault::Code::ResourceUnavailable}};
            }
            co_return Prism::Contract::DatagramSendResult{Payload.size(), {}};
        }

        /**
         * @brief 从指定地址族队列接收一个回复。
         * @param Family 选择 IPv4 或 IPv6 回复队列。
         * @param[out] Buffer 接收载荷，须保持有效至协程完成。
         * @return 等待通道或预置失败；成功返回副本长度、来源和空失败。
         * @note 取消通道错误映射为 Canceled，载荷超缓冲映射为 OversizedMsg。
         */
        [[nodiscard]] auto Receive(Prism::Contract::DatagramAddressFamily Family,
            std::span<std::uint8_t> Buffer)
            -> Net::awaitable<Prism::Contract::DatagramReceiveResult> override
        {
            if (Probe_->IgnoreReceiveCancellation)
                co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            Operation Active(Probe_, Active_);
            if (Probe_->OnReceive)
                Probe_->OnReceive();
            if (Probe_->ReceiveFailure.Failed())
                co_return Prism::Contract::DatagramReceiveResult{.Failure = Probe_->ReceiveFailure};
            auto* QueueValue = &V4_;
            if (Family == Prism::Contract::DatagramAddressFamily::Ipv6)
            {
                QueueValue = &V6_;
            }
            boost::system::error_code Error;
            auto Value = co_await QueueValue->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return Prism::Contract::DatagramReceiveResult{.Failure = {Prism::Fault::Code::Canceled}};
            if (Value.Payload.size() > Buffer.size())
                co_return Prism::Contract::DatagramReceiveResult{
                    .Failure = {Prism::Fault::Code::OversizedMsg}};
            std::copy(Value.Payload.begin(), Value.Payload.end(), Buffer.begin());
            co_return Prism::Contract::DatagramReceiveResult{Value.Payload.size(), Value.Source, {}};
        }

        /**
         * @brief 从指定地址族队列接收拥有型报文描述。
         * @param Family 选择 IPv4 或 IPv6 回复队列。
         * @param Scratch 仅用容量下限校验，达到约定缓冲区大小即可。
         * @return 等待通道或预置失败；成功移动回复载荷、来源并返回空失败。
         */
        [[nodiscard]] auto ReceivePacket(Prism::Contract::DatagramAddressFamily Family,
            std::span<std::uint8_t> Scratch)
            -> Net::awaitable<Prism::Contract::DatagramPacketResult> override
        {
            if (Probe_->IgnoreReceiveCancellation)
                co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            Operation Active(Probe_, Active_);
            if (Scratch.size() < Prism::Contract::DgramAssoc::ReceiveBufferBytes)
                co_return Prism::Contract::DatagramPacketResult{
                    .Failure = {Prism::Fault::Code::InvalidArgument}};
            if (Probe_->OnReceive)
                Probe_->OnReceive();
            if (Probe_->ReceiveFailure.Failed())
                co_return Prism::Contract::DatagramPacketResult{.Failure = Probe_->ReceiveFailure};
            auto* QueueValue = &V4_;
            if (Family == Prism::Contract::DatagramAddressFamily::Ipv6)
            {
                QueueValue = &V6_;
            }
            boost::system::error_code Error;
            auto Value = co_await QueueValue->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return Prism::Contract::DatagramPacketResult{.Failure = {Prism::Fault::Code::Canceled}};
            if (Value.Payload.size() > Scratch.size())
                co_return Prism::Contract::DatagramPacketResult{
                    .Failure = {Prism::Fault::Code::OversizedMsg}};
            co_return Prism::Contract::DatagramPacketResult{std::move(Value.Payload), std::move(Value.Source),
                {}};
        }

        /**
         * @brief 按探针配置注入关闭失败或完成首次关闭。
         * @return 注入失败时返回该失败；首次或重复成功关闭均返回成功。
         */
        [[nodiscard]] auto Close() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            if (Probe_->OnCloseAttempt)
                Probe_->OnCloseAttempt();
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
                if (Probe_->OnClosed)
                    Probe_->OnClosed();
            }
            return {};
        }

        /**
         * @brief 在关闭完成且本地活动归零后报告排空。
         * @return 尚未关闭或仍有本地活动时返回 Blocked，否则返回成功。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            if (!Closing_ || Active_ != 0)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            ++Probe_->Drained;
            if (Probe_->OnDrained)
                Probe_->OnDrained();
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

    private:
        /** @brief 创建通道和完成操作时使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 共享持有的行为、回调和计数探针。 */
        std::shared_ptr<Probe> Probe_;
        /** @brief IPv4 回复队列。 */
        Queue V4_;
        /** @brief IPv6 回复队列。 */
        Queue V6_;
        /** @brief 当前 Association 活动操作数。 */
        std::size_t Active_{0};
        /** @brief 是否已完成首次成功关闭。 */
        bool Closing_{false};
    };

    /** @brief 创建共享探针的测试 association 并返回配置的解析地址。 */
    class Factory final : public Prism::Contract::DatagramAssociationFactory
    {
    public:
        /**
         * @brief 创建共享探针的 association factory。
         * @param Value association 共享使用的测试探针。
         */
        explicit Factory(std::shared_ptr<Probe> Value) : Probe_(std::move(Value))
        {
        }

        /**
         * @brief 创建新 association 并记录执行器。
         * @param Executor 新 association 使用的执行器。
         * @param 2 当前替身不使用的 association 限额。
         * @return 成功返回新 association；分配失败时抛出异常。
         */
        [[nodiscard]] auto Open(Net::any_io_executor Executor, Prism::Contract::DatagramAssociationLimits)
            -> std::expected<std::unique_ptr<Prism::Contract::DgramAssoc>,
                Prism::Fault::Failure> override
        {
            ++Probe_->Opened;
            Probe_->Executors.push_back(Executor);
            return std::unique_ptr<Prism::Contract::DgramAssoc>(
                std::make_unique<Association>(std::move(Executor), Probe_));
        }

        /**
         * @brief 把目标端口附加到探针固定解析地址。
         * @param Target 调用期间按值持有的目标。
         * @return 等待结束并返回固定地址与目标端口的组合。
         */
        [[nodiscard]] auto Resolve(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>> override
        {
            co_return Net::ip::udp::endpoint(Probe_->Resolved, Target.Port);
        }

    private:
        /** @brief 所有派生 association 共享持有的测试探针。 */
        std::shared_ptr<Probe> Probe_;
    };
} // namespace Prism::Testing::TuicAssociation
