/** @file AnyTls.cpp @brief AnyTLS 握手工厂与失败退休实现。 */
#include <Prism/Protocols/Proxy/AnyTls/AnyTls.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Retire/Api.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Retire/Callback.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Retire/Runner.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Session/Session.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Session/State.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Write/Transfer.hpp>

#include <boost/system/system_error.hpp>

#include <exception>
#include <memory>
#include <new>
#include <system_error>
#include <utility>

namespace Prism::Anytls::Detail
{

    auto PreserveNative(Prism::Fault::Failure& Primary, const Prism::Fault::Failure& Cleanup) noexcept
        -> void
    {
        if (!Primary.Native && Cleanup.Native)
        {
            Primary.Native = Cleanup.Native;
        }
    }

    auto RetireConstructionFailure(const std::shared_ptr<TransferRetire>& Retirement,
        const SharedIoTransport& Upstream, Prism::Fault::Failure Primary)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        auto Transport = Upstream;
        const auto Attached = Retirement->Attach(std::move(Transport), Prism::Account::StreamLease{});
        if (!Attached)
        {
            PreserveNative(Primary, Attached.error());
            co_return Primary;
        }

        Retirement->RetainForRetry();
        try
        {
            const auto Retired = co_await Retirement->RetireAndDrain();
            if (!Retired)
            {
                PreserveNative(Primary, Retired.error());
            }
        }
        catch (...)
        {
            Retirement->RequestRetirement();
            PreserveNative(Primary, FailureFromException(std::current_exception()));
        }
        co_return Primary;
    }

    auto AcceptWithRetirement(SharedIoTransport Upstream, const ServerConfig& Config,
        const std::shared_ptr<TransferRetire>& Retirement)
        -> Net::awaitable<std::expected<SharedConn, Prism::Fault::Failure>>
    {
        if (!Upstream || !Retirement)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }

        SharedConn Connection;
        std::exception_ptr ConstructionFailure;
        try
        {
            Connection = std::make_shared<Conn<>>(Upstream, Config.Password);
        }
        catch (...)
        {
            ConstructionFailure = std::current_exception();
        }
        if (ConstructionFailure)
        {
            const auto Failure = co_await RetireConstructionFailure(Retirement, Upstream,
                FailureFromException(ConstructionFailure));
            co_return std::unexpected(Failure);
        }

        auto Attached = Retirement->Attach(std::static_pointer_cast<Prism::IoTransport>(Connection),
            Prism::Account::StreamLease{});
        if (!Attached)
        {
            co_return std::unexpected(Attached.error());
        }
        Upstream.reset();

        std::expected<void, Prism::Fault::Failure> Handshake;
        try
        {
            Handshake = co_await Connection->ReadHandshake();
        }
        catch (...)
        {
            Handshake = std::unexpected(FailureFromException(std::current_exception()));
        }
        if (!Handshake)
        {
            auto Failure = Handshake.error();
            Retirement->RetainForRetry();
            try
            {
                const auto Retired = co_await Retirement->RetireAndDrain();
                if (!Retired)
                {
                    PreserveNative(Failure, Retired.error());
                }
            }
            catch (...)
            {
                Retirement->RequestRetirement();
                PreserveNative(Failure, FailureFromException(std::current_exception()));
            }
            co_return std::unexpected(Failure);
        }
        co_return Connection;
    }

    auto Session::Run(Prism::Contract::MuxRootRequest Request)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const auto Root = State_;
        if (Root->Started.exchange(true))
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        std::expected<void, Prism::Fault::Failure> RunResult;
        try
        {
            RunResult = co_await RunActive(Root, std::move(Request));
        }
        catch (...)
        {
            RunResult = std::unexpected(FailureFromException(std::current_exception()));
        }
        if (!RunResult)
            Root->RecordTerminalFailure(RunResult.error());
        const auto Drained = co_await DrainRootResources(Root);
        if (!Drained)
            Root->RecordTerminalFailure(Drained.error());
        const auto Failure = Root->TerminalFailure.Load();
        if (Failure.Failed())
            co_return std::unexpected(Failure);
        if (!Drained)
            co_return std::unexpected(Drained.error());
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto Session::Activity() const
        -> std::shared_ptr<Prism::Contract::TransportAction>
    {
        return Activity_;
    }

    auto Session::IsRetired() const noexcept
        -> bool
    {
        return State_->ResourcesRetired.load(std::memory_order_acquire);
    }

    auto Session::Cancel() noexcept
        -> void
    {
        Activity_->Seal();
        State_->Stop();
    }

    auto Session::Close() noexcept
        -> void
    {
        Activity_->Seal();
        State_->Stop();
    }

    Session::Session(std::shared_ptr<State> Value)
        : State_(std::move(Value)), Activity_(std::make_shared<SessionActivity>(State_))
    {
    }

} // namespace Prism::Anytls::Detail

namespace Prism::Anytls
{

    auto Connect(SharedIoTransport Upstream, const ClientConfig& Config)
        -> Net::awaitable<std::expected<SharedConn, Prism::Fault::Failure>>
    {
        if (!Upstream)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto Prepared = Detail::TransferRetire::Prepare();
        if (!Prepared)
        {
            co_return std::unexpected(Prepared.error());
        }
        auto Retirement = std::move(*Prepared);
        SharedConn Connection;
        std::exception_ptr ConstructionFailure;
        try
        {
            Connection = std::make_shared<Conn<>>(Upstream, Config.Password);
        }
        catch (...)
        {
            ConstructionFailure = std::current_exception();
        }
        if (ConstructionFailure)
        {
            auto Failure = co_await Detail::RetireConstructionFailure(Retirement, Upstream,
                Detail::FailureFromException(ConstructionFailure));
            co_return std::unexpected(Failure);
        }

        auto Attached = Retirement->Attach(std::static_pointer_cast<Prism::IoTransport>(Connection),
            Prism::Account::StreamLease{});
        if (!Attached)
        {
            co_return std::unexpected(Attached.error());
        }
        Upstream.reset();

        std::expected<void, Prism::Fault::Failure> Handshake;
        try
        {
            Handshake = co_await Connection->WriteHandshake();
        }
        catch (...)
        {
            Handshake = std::unexpected(Detail::FailureFromException(std::current_exception()));
        }
        if (!Handshake)
        {
            auto Failure = Handshake.error();
            Retirement->RetainForRetry();
            try
            {
                const auto Retired = co_await Retirement->RetireAndDrain();
                if (!Retired)
                {
                    Detail::PreserveNative(Failure, Retired.error());
                }
            }
            catch (...)
            {
                Retirement->RequestRetirement();
                Detail::PreserveNative(Failure, Detail::FailureFromException(std::current_exception()));
            }
            co_return std::unexpected(Failure);
        }
        co_return Connection;
    }

    auto Accept(SharedIoTransport Upstream, const ServerConfig& Config)
        -> Net::awaitable<std::expected<SharedConn, Prism::Fault::Failure>>
    {
        if (!Upstream)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto Prepared = Detail::TransferRetire::Prepare();
        if (!Prepared)
        {
            co_return std::unexpected(Prepared.error());
        }
        co_return co_await Detail::AcceptWithRetirement(std::move(Upstream), Config, *Prepared);
    }

} // namespace Prism::Anytls
