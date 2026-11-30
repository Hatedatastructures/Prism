/** @file EstablishedStream.cpp @brief 已建立连接的有序预读与数据面组合。 */
#include <Prism/Transport/EstablishedStream.hpp>

#include <boost/asio/this_coro.hpp>

#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <utility>

namespace Prism::Transport
{
    EstablishedStream::EstablishedStream(std::unique_ptr<IByteStream> Stream,
        std::vector<TcpReadSegment> Segments) : Stream_(std::move(Stream)), Segments_(std::move(Segments))
    {
        if (!Stream_)
            throw std::invalid_argument("established stream requires a driver");
    }

    auto EstablishedStream::ReadSome(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
            co_return Prism::IoResult{0, {Fault::Code::Canceled}};
        if (Buffer.empty())
            co_return Prism::IoResult{};
        while (SegmentIndex_ < Segments_.size())
        {
            auto& Segment = Segments_[SegmentIndex_];
            if (PrefixOffset_ < Segment.Bytes.size())
            {
                const auto Count = (std::min)(Buffer.size(), Segment.Bytes.size() - PrefixOffset_);
                std::memcpy(Buffer.data(), Segment.Bytes.data() + PrefixOffset_, Count);
                PrefixOffset_ += Count;
                if (PrefixOffset_ != Segment.Bytes.size())
                    co_return Prism::IoResult{Count, {}};
                std::vector<std::byte>().swap(Segment.Bytes);
                PrefixOffset_ = 0;
                if (Segment.Terminal.Failed())
                    co_return Prism::IoResult{Count,
                        Segment.Delivery == TcpReadTerminalDelivery::WithLastPrefix
                            ? Segment.Terminal : Fault::Failure{}};
                ++SegmentIndex_;
                co_return Prism::IoResult{Count, {}};
            }
            if (Segment.Terminal.Failed())
                co_return Prism::IoResult{0, Segment.Terminal};
            ++SegmentIndex_;
        }
        co_return co_await Stream_->ReadSome(Buffer);
    }

    auto EstablishedStream::WriteSome(std::span<const std::byte> Buffer) -> Net::awaitable<Prism::IoResult>
    {
        co_return co_await Stream_->WriteSome(Buffer);
    }

    auto EstablishedStream::ShutdownWrite() -> Net::awaitable<ControlResult>
    {
        co_return co_await Stream_->ShutdownWrite();
    }

    auto EstablishedStream::Executor() const -> Net::any_io_executor
    {
        return Stream_->Executor();
    }
}
