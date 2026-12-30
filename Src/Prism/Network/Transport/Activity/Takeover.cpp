/**
 * @file Takeover.cpp
 * @brief 已认证载体的数据面与前缀一次性移交。
 */
#include <Prism/Network/Transport/Activity/Takeover.hpp>
#include <Prism/Network/Transport/Encrypted.hpp>
#include <Prism/Network/Transport/IoAdapter.hpp>
#include <Prism/Network/Transport/Stream/PrefixIo.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <new>
#include <system_error>
#include <vector>

namespace Prism::Transport
{
    auto Takeover::Select(SharedIoTransport Root)
        -> Net::awaitable<std::expected<std::shared_ptr<ByteStream>, Fault::Failure>>
    {
        if (!Root)
            co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        try
        {
            co_return co_await Net::co_spawn(Root->Executor(), SelectOnExecutor(Root), Net::use_awaitable);
        }
        catch (const boost::system::system_error& Error)
        {
            (void)Root->Close();
            co_return std::unexpected(Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::bad_alloc&)
        {
            (void)Root->Close();
            co_return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable});
        }
        catch (const std::system_error& Error)
        {
            (void)Root->Close();
            co_return std::unexpected(Fault::FromNative(Error.code()));
        }
        catch (...)
        {
            (void)Root->Close();
            co_return std::unexpected(Fault::Failure{Fault::Code::IoError});
        }
    }

    auto Takeover::SelectOnExecutor(SharedIoTransport Root)
        -> Net::awaitable<std::expected<std::shared_ptr<ByteStream>, Fault::Failure>>
    {
        std::vector<SharedIoTransport> Layers;
        auto Current = Root;
        std::shared_ptr<Encrypted> Tls;
        while (Current && Layers.size() < 16U)
        {
            if (auto Found = std::dynamic_pointer_cast<Encrypted>(Current))
            {
                Tls = std::move(Found);
                break;
            }
            if (!Current->SnapshotTransferRead())
                break;
            if (std::find(Layers.begin(), Layers.end(), Current) != Layers.end())
                break;
            Layers.push_back(Current);
            Current = Current->AcquireTransferNext();
        }
        if (!Tls)
            co_return std::shared_ptr<ByteStream>(std::make_shared<IoAdapter>(std::move(Root)));

        for (const auto& Layer : Layers)
        {
            if (!Layer->SealIoForTransfer())
            {
                (void)Root->Close();
                co_return std::unexpected(Fault::Failure{Fault::Code::Canceled});
            }
        }
        std::vector<TcpReadSegment> Segments;
        for (const auto& Layer : Layers)
        {
            auto Drained = co_await Layer->DrainIoForTransfer();
            if (!Drained)
            {
                (void)Root->Close();
                co_return std::unexpected(Drained.error());
            }
            auto Snapshot = Layer->SnapshotTransferRead();
            if (!Snapshot || !Layer->CommitIoTransfer())
            {
                (void)Root->Close();
                co_return std::unexpected(Fault::Failure{Fault::Code::Blocked});
            }
            TcpReadSegment Segment;
            Segment.Bytes.assign(Snapshot->Prefix.begin(), Snapshot->Prefix.end());
            Segment.Terminal = Snapshot->Terminal;
            if (Snapshot->Delivery == IoTransport::TransferTerminalDelivery::AfterPrefix)
            {
                Segment.Delivery = TcpReadTerminalDelivery::AfterPrefix;
            }
            else
            {
                Segment.Delivery = TcpReadTerminalDelivery::WithLastPrefix;
            }
            Segments.push_back(std::move(Segment));
            Layer->CommitTransferRead();
        }
        auto Plane = co_await Encrypted::Activate(std::move(Tls));
        if (!Plane)
        {
            (void)Root->Close();
            co_return std::unexpected(Plane.error());
        }
        co_return std::shared_ptr<ByteStream>(
            std::make_shared<PrefixIo>(std::move(*Plane), std::move(Segments)));
    }
} // namespace Prism::Transport
