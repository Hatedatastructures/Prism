/**
 * @file TransAct.hpp
 * @brief TrustTunnel HTTP/2 transport 的私有内联成员实现。
 */

#pragma once

#include "H2Carrier.hpp"

namespace Prism::Trusttunnel::Detail
{
    inline H2Carrier::H2Carrier(Options Value)
        : Prism::IoCarrier(Value.Executor), Executor_(std::move(Value.Executor)),
          WriteFunction_(std::move(Value.Write)), FinishFunction_(std::move(Value.Finish)),
          CloseFunction_(std::move(Value.Close)), ConsumeFunction_(std::move(Value.Consume)),
          DiscardFunction_(std::move(Value.Discard)), Notify_(Executor_, 64)
    {
    }

    inline auto H2Carrier::Executor() const
        -> ExecutorType
    {
        return Executor_;
    }

    inline auto H2Carrier::NextLayer() noexcept
        -> IoCarrier*
    {
        return nullptr;
    }

    inline auto H2Carrier::NextLayer() const noexcept
        -> const IoCarrier*
    {
        return nullptr;
    }

    inline auto H2Carrier::DrainTerminalPending() const noexcept
        -> bool
    {
        return DrainTerminal_;
    }

    inline auto H2Carrier::ReadHalfClosed() const noexcept
        -> bool
    {
        return DrainTerminal_ && ReadTerminalFailure_ &&
            ReadTerminalFailure_->Code == Prism::Fault::Code::Eof;
    }

    inline auto H2Carrier::ExchangeComplete() const noexcept
        -> bool
    {
        return RemoteEnded_ && Finished_;
    }

    inline auto H2Carrier::Authority() const
        -> std::string_view
    {
        return Authority_;
    }

    inline auto H2Carrier::Owner()
        -> std::shared_ptr<H2Carrier>
    {
        return std::static_pointer_cast<H2Carrier>(IoCarrier::shared_from_this());
    }

    template <class State>
    auto H2Carrier::ReadWork::operator()(State Operation, ReadInput Input) const
        -> void
    {
        Prism::IoCarrier::ConfigureIo(Operation);
        if (!Input.Owner)
            co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
        std::error_code Error;
        const auto Count = co_await Net::co_spawn(
            Input.Owner->Executor(), Input.Owner->ReadPartial(Input.Buffer, Error), Net::deferred);
        co_return std::tuple{Prism::IoResult{Count, Prism::Fault::FromNative(Error)}};
    }

    template <class State>
    auto H2Carrier::WriteWork::operator()(State Operation, WriteInput Input) const
        -> void
    {
        Prism::IoCarrier::ConfigureIo(Operation);
        if (!Input.Owner)
            co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
        std::error_code Error;
        const auto Result = co_await Net::co_spawn(
            Input.Owner->Executor(), Input.Owner->WritePartial(Input.Buffer), Net::deferred);
        co_return std::tuple{Prism::IoResult{Result.Bytes, Result.Failure}};
    }

    template <class State>
    auto H2Carrier::ShutdownWork::operator()(State Operation, ShutdownInput Input) const
        -> void
    {
        Prism::IoCarrier::ConfigureIo(Operation);
        if (!Input.Owner)
            co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
        const auto Result = co_await Net::co_spawn(
            Input.Owner->Executor(), Input.Owner->ShutdownPartial(), Net::deferred);
        Prism::Fault::Failure Failure;
        if (!Result)
        {
            Failure = Result.error();
        }
        co_return std::tuple{Prism::IoResult{0, Failure}};
    }

    template <class Work, class Input>
    auto H2Carrier::Initiate(Input Value, Completion Handler)
        -> void
    {
        Net::async_initiate<Completion, void(Prism::IoResult)>(
            Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
    }

    inline H2Carrier::WriteRequest::WriteRequest(WriteRequestOptions Options)
        : StreamId(Options.StreamId), Data(Options.Bytes.begin(), Options.Bytes.end()),
          EndStream(Options.EndStream),
          Done(std::make_shared<WriteSignal>(std::move(Options.Executor), 1))
    {
    }
} // namespace Prism::Trusttunnel::Detail
