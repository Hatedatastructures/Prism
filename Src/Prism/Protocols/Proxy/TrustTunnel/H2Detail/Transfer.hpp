/**
 * @file Transfer.hpp
 * @brief TrustTunnel HTTP/2 transport 的写入请求与内联实现。
 */

#pragma once

#include <Prism/Protocols/Proxy/TrustTunnel/H2Detail/Transport.hpp>

namespace Prism::Trusttunnel::Detail
{
    /** @brief 保存创建 HTTP/2 流写入请求的参数。 */
    struct H2Carrier::WriteRequestOptions final
    {
        /** @brief 写入请求使用的执行器。 */
        Net::any_io_executor Executor;

        /** @brief 目标 HTTP/2 流标识。 */
        std::int32_t StreamId;

        /** @brief 构造期间复制到请求的只读字节视图。 */
        std::span<const std::byte> Bytes;

        /** @brief 本次写入是否同时发送 END_STREAM。 */
        bool EndStream{false};
    };

    /** @brief 持有排队写入的数据及完成信号。 */
    struct H2Carrier::WriteRequest
    {
        /**
         * @brief 复制数据并创建单槽完成信号。
         * @param Options 按值取用的流、字节和结束标记。
         */
        explicit WriteRequest(WriteRequestOptions Options);

        /** @brief 目标 HTTP/2 流标识。 */
        std::int32_t StreamId;

        /** @brief 拥有型待写字节。 */
        std::vector<std::byte> Data;

        /** @brief 本次请求是否结束发送方向。 */
        bool EndStream{false};

        /** @brief 单槽写入结果通知；绑定前缓冲请求可为空。 */
        std::shared_ptr<WriteSignal> Done;
    };

    inline H2Carrier::H2Carrier(Options Value)
        : Prism::IoTransport(Value.Executor), Executor_(std::move(Value.Executor)),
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
        -> IoTransport*
    {
        return nullptr;
    }

    inline auto H2Carrier::NextLayer() const noexcept
        -> const IoTransport*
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
        return std::static_pointer_cast<H2Carrier>(IoTransport::shared_from_this());
    }

    template <class State>
    auto H2Carrier::ReadWork::operator()(State Operation, ReadInput Input) const
        -> void
    {
        Prism::IoTransport::ConfigureIo(Operation);
        if (!Input.Owner)
            co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
        std::error_code Error;
        const auto Count = co_await Net::co_spawn(Input.Owner->Executor(),
            Input.Owner->ReadPartial(Input.Buffer, Error), Net::deferred);
        co_return std::tuple{Prism::IoResult{Count, Prism::Fault::FromNative(Error)}};
    }

    template <class State>
    auto H2Carrier::WriteWork::operator()(State Operation, WriteInput Input) const
        -> void
    {
        Prism::IoTransport::ConfigureIo(Operation);
        if (!Input.Owner)
            co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
        std::error_code Error;
        const auto Result = co_await Net::co_spawn(Input.Owner->Executor(),
            Input.Owner->WritePartial(Input.Buffer), Net::deferred);
        co_return std::tuple{Prism::IoResult{Result.Bytes, Result.Failure}};
    }

    template <class State>
    auto H2Carrier::ShutdownWork::operator()(State Operation, ShutdownInput Input) const
        -> void
    {
        Prism::IoTransport::ConfigureIo(Operation);
        if (!Input.Owner)
            co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
        const auto Result =
            co_await Net::co_spawn(Input.Owner->Executor(), Input.Owner->ShutdownPartial(), Net::deferred);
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
          EndStream(Options.EndStream), Done(std::make_shared<WriteSignal>(std::move(Options.Executor), 1))
    {
    }

} // namespace Prism::Trusttunnel::Detail
