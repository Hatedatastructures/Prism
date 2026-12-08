/**
 * @file Packet.cpp
 * @brief TrustTunnel 包传输 facade 与私有状态实现。
 */

#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Proxy/TrustTunnel/ForwardAction.hpp>
#include <Prism/Protocols/Proxy/TrustTunnel/Packet.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Trusttunnel
{
    /** @brief 保存包发送的目标与载荷视图。 */
    struct Dgram::SendRequest final
    {
        std::string_view Host;
        std::uint16_t Port;
        std::span<const std::uint8_t> Payload;
    };

    /** @brief 保存包接收的输出位置。 */
    struct Dgram::ReceiveRequest final
    {
        std::string* Host;
        std::uint16_t* Port;
        std::vector<std::uint8_t>* Payload;
    };

    /** @brief 保存包承载和待读取的错误。 */
    struct Dgram::State final
    {
        explicit State(SharedIoTransport Value) : NextLayer(std::move(Value))
        {
        }

        SharedIoTransport NextLayer;
        std::shared_ptr<Detail::ForwardAction> Activity;
        std::optional<Prism::Fault::Failure> PendingReadFailure;
    };

    Dgram::Dgram(DgramRequest Request)
        : Prism::IoTransport(Request.Upstream->Executor()),
          State_(std::make_shared<State>(std::move(Request.Upstream)))
    {
        State_->Activity = std::make_shared<Detail::ForwardAction>(Prism::IoTransport::Activity(),
            State_->NextLayer->Activity(), CloseReceipt());
    }

    Dgram::~Dgram() = default;

    auto Dgram::Create(DgramRequest Request)
        -> std::expected<std::shared_ptr<Dgram>, Prism::Fault::Failure>
    {
        if (!Request.Upstream)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        return std::shared_ptr<Dgram>(new Dgram(std::move(Request)));
    }

    auto Dgram::Executor() const
        -> ExecutorType
    {
        if (!State_->NextLayer)
            return {};
        return State_->NextLayer->Executor();
    }

    auto Dgram::Activity() const noexcept
        -> std::shared_ptr<Prism::Contract::TransportAction>
    {
        return State_->Activity;
    }

    auto Dgram::RequiresExternalCloseReceipt() const noexcept
        -> bool
    {
        return true;
    }

    auto Dgram::TransportType() const noexcept
        -> Type
    {
        return Type::Udp;
    }

    auto Dgram::AsyncSendTo(std::string_view Host, std::uint16_t Port, std::span<const std::uint8_t> Payload)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return SendToState(State_, SendRequest{Host, Port, Payload});
    }

    auto Dgram::SendToState(std::shared_ptr<State> Value, SendRequest Request)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (!Value->NextLayer)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (Request.Host.size() > std::numeric_limits<std::uint8_t>::max() ||
            Request.Payload.size() > std::numeric_limits<std::uint16_t>::max())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
        }

        std::vector<std::uint8_t> Wire;
        Wire.reserve(1 + Request.Host.size() + 2 + 2 + Request.Payload.size());
        Wire.push_back(static_cast<std::uint8_t>(Request.Host.size()));
        Wire.insert(Wire.end(), Request.Host.begin(), Request.Host.end());
        Wire.push_back(static_cast<std::uint8_t>(Request.Port >> 8));
        Wire.push_back(static_cast<std::uint8_t>(Request.Port & 0xFF));
        const auto PayloadSize = static_cast<std::uint16_t>(Request.Payload.size());
        Wire.push_back(static_cast<std::uint8_t>(PayloadSize >> 8));
        Wire.push_back(static_cast<std::uint8_t>(PayloadSize & 0xFF));
        Wire.insert(Wire.end(), Request.Payload.begin(), Request.Payload.end());

        std::size_t Done = 0;
        while (Done < Wire.size())
        {
            const auto Part = co_await Value->NextLayer->WriteSome(
                AsBytes(std::span<const std::uint8_t>(Wire)).subspan(Done));
            const auto N = Part.Bytes;
            if (N > Wire.size() - Done)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            Done += N;
            if (Part.Failure.Failed())
                co_return std::unexpected(Part.Failure);
            if (N == 0)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            }
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto Dgram::AsyncReceiveFrom(std::string& Host, std::uint16_t& Port, std::vector<std::uint8_t>& Payload)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return ReceiveFromState(State_, ReceiveRequest{&Host, &Port, &Payload});
    }

    auto Dgram::ReceiveFromState(std::shared_ptr<State> Value, ReceiveRequest Request)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (!Value->NextLayer)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        Request.Host->clear();
        *Request.Port = 0;
        Request.Payload->clear();
        if (Value->PendingReadFailure)
        {
            co_return std::unexpected(*Value->PendingReadFailure);
        }

        std::array<std::uint8_t, 1> HostLength{};
        auto Read = co_await ReadExact(Value, HostLength);
        if (!Read)
            co_return std::unexpected(Read.error());
        std::vector<std::uint8_t> HostBuf(HostLength[0]);
        Read = co_await ReadExact(Value, HostBuf);
        if (!Read)
            co_return std::unexpected(Read.error());
        Request.Host->assign(reinterpret_cast<const char*>(HostBuf.data()), HostBuf.size());

        std::array<std::uint8_t, 2> PortBuf{};
        Read = co_await ReadExact(Value, PortBuf);
        if (!Read)
            co_return std::unexpected(Read.error());
        *Request.Port = static_cast<std::uint16_t>(PortBuf[0]) << 8 | PortBuf[1];
        if (Value->PendingReadFailure)
        {
            co_return std::unexpected(*Value->PendingReadFailure);
        }

        std::array<std::uint8_t, 2> LengthBuf{};
        Read = co_await ReadExact(Value, LengthBuf);
        if (!Read)
            co_return std::unexpected(Read.error());
        const auto PayloadLength = static_cast<std::size_t>(
            (static_cast<std::uint16_t>(LengthBuf[0]) << 8) | LengthBuf[1]);
        if (Value->PendingReadFailure)
        {
            co_return std::unexpected(*Value->PendingReadFailure);
        }
        Request.Payload->resize(PayloadLength);
        if (PayloadLength > 0U)
        {
            Read = co_await ReadExact(Value, *Request.Payload);
            if (!Read)
            {
                Request.Payload->clear();
                co_return std::unexpected(Read.error());
            }
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto Dgram::ReadExact(std::shared_ptr<State> Value, std::span<std::uint8_t> Buffer)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (Buffer.empty())
            co_return std::expected<void, Prism::Fault::Failure>{};
        if (Value->PendingReadFailure)
        {
            co_return std::unexpected(*Value->PendingReadFailure);
        }
        std::size_t Done = 0;
        while (Done < Buffer.size())
        {
            const auto Part = co_await Value->NextLayer->ReadSome(AsBytes(Buffer.subspan(Done)));
            if (Part.Bytes > Buffer.size() - Done)
            {
                Value->PendingReadFailure = Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument};
                co_return std::unexpected(*Value->PendingReadFailure);
            }
            Done += Part.Bytes;
            if (Part.Failure.Failed())
            {
                Value->PendingReadFailure = Part.Failure;
                if (Done == Buffer.size())
                {
                    co_return std::expected<void, Prism::Fault::Failure>{};
                }
                co_return std::unexpected(*Value->PendingReadFailure);
            }
            if (Part.Bytes == 0)
            {
                Value->PendingReadFailure = Prism::Fault::Failure{Prism::Fault::Code::Eof};
                co_return std::unexpected(*Value->PendingReadFailure);
            }
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto Dgram::StartRead(std::span<std::byte> Buffer, Completion Handler)
        -> void
    {
        if (!State_->NextLayer)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))});
            return;
        }
        if (State_->PendingReadFailure && !Buffer.empty())
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                Prism::IoResult{0, *State_->PendingReadFailure});
            return;
        }
        State_->NextLayer->ReadSome(Buffer, std::move(Handler));
    }

    auto Dgram::StartWrite(std::span<const std::byte> Buffer, Completion Handler)
        -> void
    {
        if (!State_->NextLayer)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))});
            return;
        }
        State_->NextLayer->WriteSome(Buffer, std::move(Handler));
    }

    auto Dgram::StartWriteShutdown(Completion Handler)
        -> void
    {
        if (!State_->NextLayer)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))});
            return;
        }
        State_->NextLayer->WriteShutdown(std::move(Handler));
    }

    auto Dgram::OnClose()
        -> ControlResult
    {
        ControlResult Result;
        if (State_->NextLayer)
        {
            Result = State_->NextLayer->Close();
        }
        State_->Activity->Seal();
        return Result;
    }

    auto Dgram::OnCancel()
        -> ControlResult
    {
        if (!State_->NextLayer)
            return {};
        return State_->NextLayer->Cancel();
    }

    auto Dgram::NextLayer() noexcept
        -> Prism::IoTransport*
    {
        return State_->NextLayer.get();
    }

    auto Dgram::NextLayer() const noexcept
        -> const Prism::IoTransport*
    {
        return State_->NextLayer.get();
    }

    auto Dgram::Release()
        -> SharedIoTransport
    {
        State_->Activity->ReleaseChild();
        return std::move(State_->NextLayer);
    }

    auto Dgram::Stream() const noexcept
        -> SharedIoTransport
    {
        return State_->NextLayer;
    }

    static_assert(Prism::IoTransportLike<Dgram>);
} // namespace Prism::Trusttunnel
