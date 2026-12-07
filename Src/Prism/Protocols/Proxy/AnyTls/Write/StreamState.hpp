/**
 * @file StreamState.hpp
 * @brief AnyTLS 子流队列、租约、终止和 FIN 回执状态。
 */
#pragma once

#include <Prism/Account/Auth/Lease.hpp>
#include <Prism/Contracts/Transport/MuxSession.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Protocols/Proxy/AnyTls/AnyTls.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Retire/Api.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Retire/Callback.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Retire/Runner.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Write/Transfer.hpp>

#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Anytls::Detail
{
    /** @brief 管理一条 AnyTLS 子流的队列、租约与终止回执。 */
    struct StreamState final
    {
        /** @brief 对端输入方向的终止原因。 */
        enum class InputTermination : std::uint8_t
        {
            /** @brief 尚未记录对端输入终止。 */
            None,

            /** @brief 已收到对端 FIN。 */
            PeerFin,
        };

        /** @brief 传递拥有型子流数据的通道。 */
        using DataChannel =
            Net::experimental::channel<void(boost::system::error_code, std::vector<std::byte>)>;

        /** @brief 向等待者交付 FIN 结果的通道。 */
        using FinSignal = Net::experimental::channel<void(boost::system::error_code, Prism::Fault::Failure)>;

        /**
         * @brief 创建子流状态和有界接收通道。
         * @param Ex 子流执行器。
         * @param Scope 子流任务的共享注册表。
         */
        StreamState(Net::any_io_executor Ex, std::shared_ptr<Prism::Lifecycle::TaskRegistry> Scope)
            : Data(std::make_shared<DataChannel>(Ex, 32)), Tasks(std::move(Scope))
        {
        }

        /** @brief 取消等待者后关闭输入通道。 */
        auto CloseInput()
            -> void
        {
            Data->cancel();
            Data->close();
        }

        /**
         * @brief 请求取消子流、嵌套会话、出站载体及关联任务。
         * @details FIN 已开始且未完成时交付 Canceled。
         */
        auto Cancel() noexcept
            -> void
        {
            if (FinSent)
                CompleteFin({Prism::Fault::Code::Canceled});
            try
            {
                Cancellation.emit(Net::cancellation_type::all);
            }
            catch (...)
            {
                SaveCloseFailure(std::current_exception());
            }
            try
            {
                CloseInput();
            }
            catch (...)
            {
                SaveCloseFailure(std::current_exception());
            }
            if (Nested)
            {
                try
                {
                    Nested->Cancel();
                }
                catch (...)
                {
                    SaveCloseFailure(std::current_exception());
                }
            }
            if (Outbound)
            {
                try
                {
                    const auto Canceled = Outbound->Cancel();
                    if (!Canceled)
                    {
                        const auto Stored = ControlFailure.TrySet(Canceled.error());
                        (void)Stored;
                    }
                }
                catch (...)
                {
                    SaveCloseFailure(std::current_exception());
                }
            }
            try
            {
                (void)Tasks->Cancel();
            }
            catch (...)
            {
                SaveCloseFailure(std::current_exception());
            }
        }

        /**
         * @brief 保存首个关闭异常。
         * @param Error 待保存异常；已有异常时忽略。
         */
        auto SaveCloseFailure(std::exception_ptr Error) noexcept
            -> void
        {
            if (!CloseFailure && Error)
                CloseFailure = std::move(Error);
        }

        /** @brief 对端流标识。 */
        std::uint32_t Id{0};
        /** @brief 跟踪该子流任务的正式身份。 */
        Prism::Lifecycle::TaskIdentity Identity;
        /** @brief 本子流持有的账户流租约。 */
        Prism::Account::StreamLease Lease;
        /** @brief 传递拥有型接收数据的通道。 */
        std::shared_ptr<DataChannel> Data;
        /** @brief 子流关联任务的注册表。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks;
        /** @brief 子流写向出站载体。 */
        Prism::SharedIoTransport Outbound;
        /** @brief 接管出站载体和租约的退休 owner。 */
        std::shared_ptr<TransferRetire> Retirement;
        /** @brief 是否已把 Outbound 和租约交给 Retirement。 */
        bool RetirementAttached{false};
        /** @brief 子流承载的嵌套 Mux 会话。 */
        std::shared_ptr<Prism::Contract::MuxSession> Nested;
        /** @brief 取消该子流全部异步操作的信号。 */
        Net::cancellation_signal Cancellation;
        /** @brief 关闭路径保存的首个异常。 */
        std::exception_ptr CloseFailure;
        /** @brief 控制命令记录的首个失败。 */
        Prism::Fault::FailState ControlFailure;
        /** @brief 对端输入方向的首个终止原因。 */
        InputTermination InputTermination_{InputTermination::None};
        /** @brief 是否已开始发送本地 FIN。 */
        bool FinSent{false};
        /** @brief 是否已交付 FIN 完成结果。 */
        bool FinCompleted{false};
        /** @brief FIN 完成时保存的结果。 */
        Prism::Fault::Failure FinFailure;
        /** @brief 等待 FIN 完成结果的调用者。 */
        std::vector<std::shared_ptr<FinSignal>> FinWaiters;

        /**
         * @brief 保存首个 FIN 结果并通知等待者。
         * @param Failure 写出成功或失败的结果。
         */
        auto CompleteFin(const Prism::Fault::Failure Failure) noexcept
            -> void
        {
            if (FinCompleted)
                return;
            FinCompleted = true;
            FinFailure = Failure;
            for (const auto& Waiter : FinWaiters)
                (void)Waiter->try_send(boost::system::error_code{}, Failure);
            FinWaiters.clear();
        }

        /**
         * @brief 等待已开始的 FIN 操作完成。
         * @return 等待结束后返回 FIN 结果；通道失败时返回相应原因。
         * @details 首个结果粘滞；等待时禁用取消。
         */
        [[nodiscard]] auto WaitFin()
            -> Net::awaitable<Prism::Fault::Failure>
        {
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            if (FinCompleted)
                co_return FinFailure;
            auto Signal = std::make_shared<FinSignal>(Data->get_executor(), 1);
            FinWaiters.push_back(Signal);
            boost::system::error_code Error;
            const auto Failure =
                co_await Signal->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return Prism::Fault::FromNative(static_cast<std::error_code>(Error));
            co_return Failure;
        }

        /**
         * @brief 保存首个输入终止原因。
         * @param Reason 对端输入方向的终止原因。
         */
        auto MarkInputTermination(const InputTermination Reason) noexcept
            -> void
        {
            if (InputTermination_ == InputTermination::None)
                InputTermination_ = Reason;
        }

        /**
         * @brief 查询是否已记录输入终止。
         * @return 已记录时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsInputTerminated() const noexcept
            -> bool
        {
            return InputTermination_ != InputTermination::None;
        }

        /**
         * @brief 判断中继取消是否属于预期收尾。
         * @param Failure 中继返回的失败值。
         * @param RootStopping 根会话是否正在停止。
         * @return 中继取消且满足以下条件时返回 true：已收到对端 FIN，或根停机且未记终止原因；否则返回 false。
         */
        [[nodiscard]] auto IsExpectedRelayCancellation(const Prism::Fault::Failure Failure,
            const bool RootStopping) const noexcept
            -> bool
        {
            if (Failure.Code != Prism::Fault::Code::Canceled)
                return false;
            return InputTermination_ == InputTermination::PeerFin ||
                (RootStopping && InputTermination_ == InputTermination::None);
        }
    };
} // namespace Prism::Anytls::Detail
