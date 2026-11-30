/** @file EstablishedActivation.cpp @brief 已认证载体的数据面与前缀一次性移交。 */
#include <Prism/Transport/EstablishedActivation.hpp>
#include <Prism/Transport/CarrierStream.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/EstablishedStream.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>
#include <algorithm>
#include <new>
#include <system_error>
#include <vector>

namespace Prism::Transport
{
    auto EstablishedActivation::Select(SharedTransmission Root)
        -> Net::awaitable<std::expected<std::shared_ptr<IByteStream>, Fault::Failure>>
    {
        if (!Root) co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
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

    auto EstablishedActivation::SelectOnExecutor(SharedTransmission Root)
        -> Net::awaitable<std::expected<std::shared_ptr<IByteStream>, Fault::Failure>>
    {
        std::vector<SharedTransmission> Layers;
        auto Current = Root;
        std::shared_ptr<Encrypted> Tls;
        while (Current && Layers.size() < 16U)
        {
            if (auto Found = std::dynamic_pointer_cast<Encrypted>(Current))
            {
                Tls = std::move(Found);
                break;
            }
            if (!Current->SnapshotTransferRead()) break;
            if (std::find(Layers.begin(), Layers.end(), Current) != Layers.end()) break;
            Layers.push_back(Current);
            Current = Current->AcquireTransferNext();
        }
        if (!Tls)
            co_return std::shared_ptr<IByteStream>(std::make_shared<CarrierStream>(std::move(Root)));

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
            Segment.Delivery = Snapshot->Delivery == Transmission::TransferTerminalDelivery::AfterPrefix
                ? TcpReadTerminalDelivery::AfterPrefix : TcpReadTerminalDelivery::WithLastPrefix;
            Segments.push_back(std::move(Segment));
            Layer->CommitTransferRead();
        }
        auto Plane = co_await Encrypted::Activate(std::move(Tls));
        if (!Plane)
        {
            (void)Root->Close();
            co_return std::unexpected(Plane.error());
        }
        class SharedPlane final : public IByteStream
        {
        public:
            explicit SharedPlane(std::shared_ptr<IByteStream> Value) : Plane_(std::move(Value)) {}
            auto ReadSome(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override
            { co_return co_await Net::co_spawn(Plane_->Executor(), Plane_->ReadSome(Buffer), Net::use_awaitable); }
            auto WriteSome(std::span<const std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override
            { co_return co_await Net::co_spawn(Plane_->Executor(), Plane_->WriteSome(Buffer), Net::use_awaitable); }
            auto ShutdownWrite() -> Net::awaitable<ControlResult> override
            { co_return co_await Net::co_spawn(Plane_->Executor(), Plane_->ShutdownWrite(), Net::use_awaitable); }
            auto Executor() const -> Net::any_io_executor override { return Plane_->Executor(); }
        private:
            std::shared_ptr<IByteStream> Plane_;
        };
        auto Driver = std::make_unique<SharedPlane>(std::move(*Plane));
        co_return std::shared_ptr<IByteStream>(
            std::make_shared<EstablishedStream>(std::move(Driver), std::move(Segments)));
    }
}
