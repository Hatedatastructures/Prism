/** @file Control.cpp @brief TUIC 关联释放控制流及其真实退休。 */
#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Protocols/Tuic/ConnAdmit.hpp>
#include <Prism/Protocols/Tuic/Detail/AdmitTypes.hpp>
#include <Prism/Protocols/Tuic/Detail/DgramSess.hpp>

#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <variant>
#include <vector>

namespace Prism::Tuic
{
    namespace
    {
        /**
         * @brief 判断生命周期失败是否可重试。
         * @param Failure 待判断的失败。
         * @return 取消、暂不可用或阻塞时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetryableLifecycleFailure(const Prism::Fault::Failure Failure) noexcept
            -> bool
        {
            return Failure.Failed() &&
                (Failure.Code == Prism::Fault::Code::Canceled ||
                    Failure.Code == Prism::Fault::Code::WouldBlock ||
                    Failure.Code == Prism::Fault::Code::Blocked);
        }

        /** @brief 已解析的关联释放命令和读取时观察到的终态。 */
        struct ControlMessage final
        {
            /** @brief 要释放的关联标识。 */
            std::uint16_t Id{0};
            /** @brief 读完命令时同时观察到的传输终态。 */
            std::optional<Prism::Fault::Failure> Terminal;
        };

        /**
         * @brief 从载体读满一个控制字段。
         * @param Carrier 共享持有的载体。
         * @param Wire 借用的输出缓冲，须保持有效至协程结束。
         * @param[out] Terminal 字段读满时观察到的终态，须保持有效至协程结束。
         * @return 等待读取结束；读满时返回成功，否则返回读取失败。
         */
        [[nodiscard]] auto ReadControlField(Prism::SharedIoCarrier Carrier, std::span<std::uint8_t> Wire,
            std::optional<Prism::Fault::Failure>& Terminal)
            -> Net::awaitable<Prism::Fault::Failure>
        {
            std::size_t Done = 0;
            while (Done < Wire.size())
            {
                const auto Remaining = Wire.size() - Done;
                const auto Part = co_await Carrier->ReadSome(Prism::AsBytes(Wire.subspan(Done)));
                if (Part.Bytes > Remaining)
                    co_return Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument};
                Done += Part.Bytes;
                if (Done == Wire.size())
                {
                    if (Part.Failure.Failed())
                        Terminal = Part.Failure;
                    break;
                }
                if (Part.Failure.Failed())
                    co_return Part.Failure;
                if (Part.Bytes == 0U)
                    co_return Prism::Fault::Failure{Prism::Fault::Code::Eof};
            }
            co_return Prism::Fault::Failure{};
        }

        /**
         * @brief 读取并解析关联释放命令。
         * @param Carrier 共享持有的控制流。
         * @return 等待解析结束；成功返回命令及末次读取终态，失败返回协议或传输错误。
         */
        [[nodiscard]] auto ReadControl(Prism::SharedIoCarrier Carrier)
            -> Net::awaitable<std::expected<ControlMessage, Prism::Fault::Failure>>
        {
            std::array<std::uint8_t, 2> Header{};
            std::optional<Prism::Fault::Failure> Terminal;
            const auto HeaderFailure = co_await ReadControlField(Carrier, Header, Terminal);
            if (HeaderFailure.Failed())
                co_return std::unexpected(HeaderFailure);
            if (Header[0] != ProtocolVersion)
                co_return std::unexpected(Prism::Fault::FromNative(make_error_code(Error::BadMessage)));
            if (Header[1] != CmdDissociate)
                co_return std::unexpected(Prism::Fault::FromNative(make_error_code(Error::BadMessage)));
            if (Terminal)
                co_return std::unexpected(*Terminal);
            std::array<std::uint8_t, 2> Id{};
            const auto IdFailure = co_await ReadControlField(Carrier, Id, Terminal);
            if (IdFailure.Failed())
                co_return std::unexpected(IdFailure);
            co_return ControlMessage{
                static_cast<std::uint16_t>(static_cast<std::uint16_t>(Id[0]) << 8U | Id[1]), Terminal};
        }

        /**
         * @brief 计时到期后请求取消和关闭控制流。
         * @param Carrier 共享持有的控制流。
         * @param Timer 借用的计时器，须保持有效至协程结束。
         * @return 等待超时处理结束；成功无值，不可重试的取消或关闭失败及处理异常作为错误返回。
         */
        [[nodiscard]] auto ExpireControl(Prism::SharedIoCarrier Carrier, Net::steady_timer& Timer)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_await Timer.async_wait(Net::use_awaitable);
            std::exception_ptr Exception;
            try
            {
                const auto Canceled = Carrier->Cancel();
                const auto Closed = Carrier->Close();
                if (!Canceled && !IsRetryableLifecycleFailure(Canceled.error()))
                    co_return std::unexpected(Canceled.error());
                if (!Closed && !IsRetryableLifecycleFailure(Closed.error()))
                    co_return std::unexpected(Closed.error());
                co_return std::expected<void, Prism::Fault::Failure>{};
            }
            catch (...)
            {
                Exception = std::current_exception();
            }
            co_return std::unexpected(Prism::Contract::InboundAdm::ExceptionFailure(Exception));
        }
    } // namespace

    auto ConnAdmit::StartControl(Prism::SharedIoCarrier Carrier, InputReservation Input)
        -> void
    {
        if (!Carrier || Closed_ || ActiveControls_.size() >= MaxPendingInputs)
        {
            QueueRejectedTransmission(std::move(Carrier), std::move(Input));
            return;
        }
        const auto Id = NextControlId_++;
        try
        {
            if (!ActiveControls_.emplace(Id, ActiveControl{Carrier}).second)
            {
                QueueRejectedTransmission(std::move(Carrier), std::move(Input));
                return;
            }
        }
        catch (...)
        {
            RecordFatal(std::current_exception());
            RetainFailedCarrier(std::move(Carrier));
            return;
        }
        auto Self = shared_from_this();
        try
        {
            Net::co_spawn(Executor_, Self->ServeControl(Carrier),
                [Self, Id, Input = std::move(Input)](std::exception_ptr Error,
                    std::expected<void, Prism::Fault::Failure> Result) mutable
                {
                    Self->FinishControl(Id, std::move(Error), std::move(Result));
                    Input.Reset();
                    Self->MaybeFinishClose();
                });
        }
        catch (...)
        {
            // 不推测 co_spawn 是否接受了任务；保留 carrier 并阻止虚假 drain。
            RecordFatal(std::current_exception());
        }
    }

    auto ConnAdmit::ServeControl(Prism::SharedIoCarrier Carrier)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        auto Result = std::expected<void, Prism::Fault::Failure>{};
        std::exception_ptr Exception;
        try
        {
            Net::steady_timer Timer(Executor_);
            Timer.expires_after(std::chrono::seconds(5));
            using Net::experimental::awaitable_operators::operator||;
            auto Command = co_await (ReadControl(Carrier) || ExpireControl(Carrier, Timer));
            if (Command.index() == 0U)
            {
                const auto& Message = std::get<0>(Command);
                if (Message && DatagramSession_)
                {
                    const auto Closed = DatagramSession_->Dissociate(Message->Id);
                    if (!Closed)
                        Result = std::unexpected(Closed.error());
                }
                if (Message && Message->Terminal && Result &&
                    Message->Terminal->Code != Prism::Fault::Code::Eof &&
                    !(Closed_ && IsRetryableLifecycleFailure(*Message->Terminal)))
                    Result = std::unexpected(*Message->Terminal);
                if (!Message && Result && Message.error().Code != Prism::Fault::Code::Eof &&
                    !(Closed_ && IsRetryableLifecycleFailure(Message.error())) &&
                    Message.error().Native !=
                        static_cast<std::error_code>(make_error_code(Error::BadMessage)))
                    Result = std::unexpected(Message.error());
            }
            else
            {
                const auto& TimedOut = std::get<1>(Command);
                if (!TimedOut)
                    Result = std::unexpected(TimedOut.error());
                else
                    Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Timeout});
            }
        }
        catch (...)
        {
            Exception = std::current_exception();
        }
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Exception && !Closed_)
            Result = std::unexpected(Prism::Contract::InboundAdm::ExceptionFailure(Exception));
        const auto Drained = co_await DrainTransmission(Carrier);
        if (!Drained)
            PreserveLifecycleFailure(Result, Drained.error());
        co_return Result;
    }

    auto ConnAdmit::FinishControl(std::uint64_t Id, std::exception_ptr Exception,
        std::expected<void, Prism::Fault::Failure> Result) noexcept
        -> void
    {
        const auto Found = ActiveControls_.find(Id);
        if (Found == ActiveControls_.end())
        {
            RecordFailure({Prism::Fault::Code::Blocked});
            Inputs_.Block();
            return;
        }
        Found->second.Finished = true;
        if (Exception)
        {
            RecordFatal(std::move(Exception));
            return;
        }
        if (!Result)
        {
            if (!IsRetryableLifecycleFailure(Result.error()))
                RecordFailure(Result.error());
            return;
        }
        Found->second.Retired = true;
        if (!ControlsClosing_)
            ActiveControls_.erase(Found);
    }

    auto ConnAdmit::DrainControls()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        std::vector<std::pair<std::uint64_t, Prism::SharedIoCarrier>> Pending;
        Pending.reserve(ActiveControls_.size());
        for (const auto& [Id, Value] : ActiveControls_)
        {
            if (!Value.Finished)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            Pending.emplace_back(Id, Value.Carrier);
        }
        auto Result = std::expected<void, Prism::Fault::Failure>{};
        for (auto [Id, Carrier] : Pending)
        {
            const auto Drained = co_await DrainTransmission(Carrier);
            if (!Drained)
            {
                PreserveLifecycleFailure(Result, Drained.error());
                continue;
            }
            const auto Found = ActiveControls_.find(Id);
            if (Found != ActiveControls_.end() && Found->second.Carrier == Carrier)
                ActiveControls_.erase(Found);
        }
        co_return Result;
    }
} // namespace Prism::Tuic
