/** @file TlsDataPlaneTakeover.cpp @brief TLS 数据面租约的所有权与接管判定。 */
#include <Prism/Transport/Detail/TlsDataPlaneTakeover.hpp>
#include <Prism/Transport/Activity/Io.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <cstddef>
#include <memory>
#include <utility>

namespace Prism::Transport::Detail
{
    TlsDataPlaneTakeover::TlsDataPlaneTakeover(
        std::shared_ptr<TlsStream> Stream, std::unique_ptr<IByteStream> Plane) noexcept
        : Stream_(std::move(Stream)), Plane_(std::move(Plane))
    {
    }

    TlsDataPlaneTakeover::~TlsDataPlaneTakeover()
    {
        Reset();
    }

    auto TlsDataPlaneTakeover::operator=(TlsDataPlaneTakeover&& Other) noexcept -> TlsDataPlaneTakeover&
    {
        if (this != &Other)
        {
            Reset();
            Stream_ = std::move(Other.Stream_);
            Plane_ = std::move(Other.Plane_);
        }
        return *this;
    }

    auto TlsDataPlaneTakeover::Reset() noexcept -> void
    {
        Plane_.reset();
        if (Stream_)
        {
            Stream_->ReleaseDataPlane();
            Stream_.reset();
        }
    }

    auto TryTakeoverTlsDataPlane(Transmission& Upstream) noexcept -> TlsDataPlaneTakeover
    {
        try
        {
            auto* Encrypted = dynamic_cast<Transport::Encrypted*>(&Upstream);
            for (auto* ProbeNode = Encrypted ? nullptr : Upstream.NextLayer(); !Encrypted && ProbeNode;
                ProbeNode = ProbeNode->NextLayer())
            {
                Encrypted = dynamic_cast<Transport::Encrypted*>(ProbeNode);
            }
            if (!Encrypted)
                return {};
            Reliable* Leaf = nullptr;
            auto* Current = Encrypted->NextLayer();
            for (std::size_t Depth = 0; Current && Depth < 16; ++Depth)
            {
                if (auto* Candidate = dynamic_cast<Reliable*>(Current))
                {
                    Leaf = Candidate;
                    break;
                }
                Current = Current->NextLayer();
            }
            if (!Leaf)
                return {};
            const auto SharedLeaf = std::static_pointer_cast<Reliable>(Leaf->shared_from_this());
            auto& Stream = Encrypted->Stream();
            auto Plane = Stream.AcquireDataPlane(std::move(SharedLeaf), Stream.get_executor());
            if (!Plane)
                return {};
            return TlsDataPlaneTakeover{Encrypted->StreamOwner(), std::move(Plane)};
        }
        catch (...)
        {
            return {};
        }
    }

    auto AwaitTlsDataPlaneIdle(std::shared_ptr<Transmission> Upstream) -> boost::asio::awaitable<bool>
    {
        if (!Upstream) co_return false;
        auto* Current = Upstream.get();
        Encrypted* Tls = nullptr;
        for (std::size_t Depth = 0; Current && Depth < 16U; ++Depth)
        {
            Tls = dynamic_cast<Encrypted*>(Current);
            if (Tls) break;
            Current = Current->NextLayer();
        }
        if (!Tls) co_return false;
        auto Stream = Tls->StreamOwner();
        if (!Stream) co_return false;
        auto Activity = std::dynamic_pointer_cast<IoActivity>(Stream->Activity());
        if (!Activity) co_return false;
        co_await boost::asio::post(Stream->get_executor(), boost::asio::use_awaitable);
        if (Activity->IsIdle()) co_return true;
        co_return co_await Activity->WaitReturned();
    }
}
