/** @file Writer.hpp @brief AnyTLS 唯一完整帧 writer，拥有 encoded buffer 和每个 producer completion。 */
#pragma once
#include <Prism/Lifecycle/Task/Registry.hpp>
#include <Prism/Protocols/Anytls/Frame.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/IByteStream.hpp>

#include <boost/asio/dispatch.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <exception>
#include <expected>
#include <optional>
#include <system_error>

namespace Prism::Anytls::Detail
{
    struct WriteResult final
    {
        std::size_t PayloadBytes{0};
        Prism::Fault::Failure Failure{};
    };

    [[nodiscard]] inline auto WriterFailureFromException(std::exception_ptr Exception) noexcept
        -> Prism::Fault::Failure
    {
        try
        {
            if (Exception)
                std::rethrow_exception(Exception);
        }
        catch (const boost::system::system_error& Error)
        {
            return Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
        }
        catch (const std::system_error& Error)
        {
            return Prism::Fault::FromNative(Error.code());
        }
        catch (...)
        {
            return {Prism::Fault::Code::IoError};
        }
        return {Prism::Fault::Code::IoError};
    }

    class FrameWriter final : public std::enable_shared_from_this<FrameWriter>
    {
    public:
        FrameWriter(Prism::SharedTransmission Stream, std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks)
            : Stream_(std::move(Stream)), Fast_(Stream_ ? Stream_->AcquireRelayStream() : nullptr),
              Tasks_(std::move(Tasks))
        {
        }
        auto BindIdentity(Prism::Lifecycle::TaskIdentity Identity) -> void
        {
            Identity_ = Identity;
        }
        /** @brief 接管完整帧并等唯一 writer 完成；取消不销毁 writer 借用的帧，错误返回实际 payload byte。 */
        [[nodiscard]] auto Send(Frame Value) -> Net::awaitable<WriteResult>
        {
            co_await Net::dispatch(Tasks_->Executor(), Net::use_awaitable);
            if (Closed_)
                co_return WriteResult{.Failure = {Prism::Fault::Code::Canceled}};
            if (FirstFailure_.Failed())
                co_return WriteResult{.Failure = FirstFailure_};
            if (Value.Payload.size() > 65535)
                co_return WriteResult{.Failure = {Prism::Fault::Code::InvalidArgument}};
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            // 控制帧（auth/settings/FIN/心跳）：先在批次内保序追加数据余量并冲刷，
            // 再写入控制帧本身并冲刷尽，交付即物理写完成——保持旧的逐帧完成语义。
            try
            {
                const auto Wire = Encode(std::move(Value));
                Prism::Fault::Failure Failure;
                Batch_.insert(Batch_.end(), Wire.begin(), Wire.end());
                Failure = co_await FlushBatch(shared_from_this());
                if (Failure.Failed())
                {
                    RecordFailure(Failure);
                    (void)Close();
                    co_return WriteResult{.Failure = Failure};
                }
                const auto PayloadBytes =
                    Wire.size() > 7U ? Wire.size() - 7U : 0U;
                co_return WriteResult{.PayloadBytes = PayloadBytes};
            }
            catch (...)
            {
                const auto Failure = WriterFailureFromException(std::current_exception());
                RecordFailure(Failure);
                co_return WriteResult{.Failure = Failure};
            }
        }
        /**
         * @brief relay 窗口帧追加：编码进批次，仅在窗口最后一帧或批满时冲刷。
         * @details 所有权移交语义与 QueueView 一致；FlushNow=false 时只入批，
         *          由调用方承诺在同串行域内随后以 FlushNow=true 或 Flush() 收口。
         */
        [[nodiscard]] auto QueueWindow(FrameView Value, bool FlushNow) -> Net::awaitable<WriteResult>
        {
            const auto PayloadBytes = Value.Payload.size();
            if (PayloadBytes > 65535U)
                co_return WriteResult{.Failure = {Prism::Fault::Code::InvalidArgument}};
            if (Closed_)
                co_return WriteResult{.Failure = {Prism::Fault::Code::Canceled}};
            if (FirstFailure_.Failed())
                co_return WriteResult{.Failure = FirstFailure_};
            try
            {
                const auto Wire = EncodeView(Value);
                Prism::Fault::Failure Failure;
                Batch_.insert(Batch_.end(), Wire.begin(), Wire.end());
                if (FlushNow || Batch_.size() >= BatchWindowLimit)
                {
                    Failure = co_await FlushBatch(shared_from_this());
                }
                if (Failure.Failed())
                {
                    RecordFailure(Failure);
                    (void)Close();
                    co_return WriteResult{.Failure = Failure};
                }
                co_return WriteResult{.PayloadBytes = PayloadBytes};
            }
            catch (...)
            {
                const auto Failure = WriterFailureFromException(std::current_exception());
                RecordFailure(Failure);
                co_return WriteResult{.Failure = Failure};
            }
        }
        /**
         * @brief 返回 awaitable 前同步编码借用 payload。
         * @details Payload 只借用到本次调用返回；返回的协程仅持有 owning wire 与长度。
         */
        [[nodiscard]] auto SendView(FrameView Value) -> Net::awaitable<WriteResult>
        {
            const auto PayloadBytes = Value.Payload.size();
            auto Wire = EncodeView(Value);
            return SendEncoded(std::move(Wire), PayloadBytes);
        }
        /**
         * @brief 数据面在编码完成后立即把 owning wire 放入有界队列。
         * @details 队列最多保存 8 帧；满时 producer 等待一次真实写 completion 释放 credit。
         *          借用 payload 只在 EncodeView 返回前使用，后续由 writer 唯一持有 wire。
         */
        [[nodiscard]] auto QueueView(FrameView Value) -> Net::awaitable<WriteResult>
        {
            const auto PayloadBytes = Value.Payload.size();
            if (PayloadBytes > 65535U)
                co_return WriteResult{.Failure = {Prism::Fault::Code::InvalidArgument}};
            if (Closed_)
                co_return WriteResult{.Failure = {Prism::Fault::Code::Canceled}};
            if (FirstFailure_.Failed())
                co_return WriteResult{.Failure = FirstFailure_};
            try
            {
                // 融合写：帧编码后直接追加进共享批次并完成所有权移交；
                // 批满同步冲刷，否则挂一次延迟冲刷续体——同 strand 同 slice 入批的
                // 后续帧合并进同一次物理写。不再有入队/出队/泵往返的逐帧 ping-pong。
                const auto Wire = EncodeView(Value);
                Prism::Fault::Failure Failure;
                Batch_.insert(Batch_.end(), Wire.begin(), Wire.end());
                Failure = co_await FlushBatch(shared_from_this());
                if (Failure.Failed())
                {
                    RecordFailure(Failure);
                    (void)Close();
                    co_return WriteResult{.Failure = Failure};
                }
                co_return WriteResult{.PayloadBytes = PayloadBytes};
            }
            catch (...)
            {
                const auto Failure = WriterFailureFromException(std::current_exception());
                RecordFailure(Failure);
                co_return WriteResult{.Failure = Failure};
            }
        }
        /** @brief 等待所有已经入队的 wire 真正写完，再允许协议关闭 root。 */
        [[nodiscard]] auto Flush() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Net::dispatch(Tasks_->Executor(), Net::use_awaitable);
            if (Closed_)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            if (FirstFailure_.Failed())
                co_return std::unexpected(FirstFailure_);
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            // 融合写下没有队列：批次余量即全部未完成写，冲刷尽即 Flush 完成。
            const auto Failure = co_await FlushBatch(shared_from_this());
            if (Failure.Failed())
            {
                RecordFailure(Failure);
                co_return std::unexpected(Failure);
            }
            if (FirstFailure_.Failed())
                co_return std::unexpected(FirstFailure_);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        /** @brief 所属 executor 封止 writer、完成所有排队 producer；active buffer 由实际 I/O task 持有到退出。 */
        auto Close() noexcept -> std::expected<void, Prism::Fault::Failure>
        {
            if (Closed_)
            {
                if (FirstFailure_.Failed())
                    return std::unexpected(FirstFailure_);
                return std::expected<void, Prism::Fault::Failure>{};
            }
            Closed_ = true;
            if (Stream_)
            {
                try
                {
                    const auto Canceled = Stream_->Cancel();
                    if (!Canceled)
                        RecordFailure(Canceled.error());
                }
                catch (...)
                {
                    RecordFailure(WriterFailureFromException(std::current_exception()));
                }
                try
                {
                    const auto Closed = Stream_->Close();
                    if (!Closed)
                        RecordFailure(Closed.error());
                }
                catch (...)
                {
                    RecordFailure(WriterFailureFromException(std::current_exception()));
                }
            }
            if (FirstFailure_.Failed())
                return std::unexpected(FirstFailure_);
            return std::expected<void, Prism::Fault::Failure>{};
        }

        /** @brief frame reader 借用的同步数据面；未接管 TLS 时为空。 */
        [[nodiscard]] auto Plane() noexcept -> Prism::Transport::IByteStream*
        {
            return Plane_.get();
        }

        /** @brief 在 task tree 排空后、carrier drain 前归还数据面驱动权并释放直连 token。 */
        auto ReleasePlane() noexcept -> void
        {
            Plane_.reset();
        }

    private:
        /** @brief 只接管 owning wire；executor、关闭状态与 producer 等待均在此协程中处理。 */
        [[nodiscard]] auto SendEncoded(std::vector<std::byte> Wire, std::size_t PayloadBytes)
            -> Net::awaitable<WriteResult>
        {
            co_await Net::dispatch(Tasks_->Executor(), Net::use_awaitable);
            if (Closed_)
                co_return WriteResult{.Failure = {Prism::Fault::Code::Canceled}};
            if (FirstFailure_.Failed())
                co_return WriteResult{.Failure = FirstFailure_};
            if (PayloadBytes > 65535)
                co_return WriteResult{.Failure = {Prism::Fault::Code::InvalidArgument}};
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            try
            {
                Batch_.insert(Batch_.end(), Wire.begin(), Wire.end());
                const auto Failure = co_await FlushBatch(shared_from_this());
                if (Failure.Failed())
                {
                    RecordFailure(Failure);
                    (void)Close();
                    co_return WriteResult{.Failure = Failure};
                }
                co_return WriteResult{.PayloadBytes = PayloadBytes};
            }
            catch (...)
            {
                const auto Failure = WriterFailureFromException(std::current_exception());
                RecordFailure(Failure);
                co_return WriteResult{.Failure = Failure};
            }
        }

        auto RecordFailure(Prism::Fault::Failure Failure) noexcept -> void
        {
            if (!FirstFailure_.Failed())
                FirstFailure_ = Failure;
        }

    public:
        /** @brief 在帧循环启动前激活所选 TLS，失败由根连接退休。 */
        [[nodiscard]] auto EnsurePlane() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (!Stream_ || !Fast_) co_return std::expected<void, Prism::Fault::Failure>{};
            auto* Next = Stream_->NextLayer();
            auto* Tls = dynamic_cast<Prism::Transport::Encrypted*>(Next);
            if (!Tls) co_return std::expected<void, Prism::Fault::Failure>{};
            auto Owner = std::static_pointer_cast<Prism::Transport::Encrypted>(Tls->shared_from_this());
            Fast_.reset();
            auto Result = co_await Prism::Transport::Encrypted::Activate(std::move(Owner));
            if (!Result) co_return std::unexpected(Result.error());
            Plane_ = std::move(*Result);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
    private:
        /** @brief 冲刷批次到 plane 或回退载体；批次内帧严格保序。 */
        [[nodiscard]] static auto WriteWire(const std::shared_ptr<FrameWriter>& Owner,
            std::span<const std::byte> Chunk) -> Net::awaitable<Prism::IoResult>
        {
            if (auto* Plane = Owner->Plane_.get())
            {
                co_return co_await Net::co_spawn(Plane->Executor(), Plane->WriteSome(Chunk), Net::use_awaitable);
            }
            if (Owner->Fast_)
            {
                co_return co_await Owner->Fast_->WriteSome(Chunk);
            }
            if (Owner->Stream_)
            {
                co_return co_await Owner->Stream_->WriteSome(Chunk);
            }
            co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
        }

        /** @brief 批次内全部字节写入 wire；返回首个失败。 */
        [[nodiscard]] static auto FlushBatch(const std::shared_ptr<FrameWriter>& Owner)
            -> Net::awaitable<Prism::Fault::Failure>
        {
            // 单冲刷序列化：内联冲刷挂起期间可能已有追加进批次；
            // 冲刷结束后若批次又有余量，由本调用方继续收口冲刷，保证次序且不丢尾帧。
            if (Owner->Flushing_)
            {
                Owner->FlushAgain_ = true;
                co_return Prism::Fault::Failure{};
            }
            Owner->Flushing_ = true;
            struct FlushScope final
            {
                FrameWriter& Owner;
                ~FlushScope()
                {
                    Owner.Flushing_ = false;
                }
            } Scope{*Owner};
            while (true)
            {
                if (Owner->Batch_.empty())
                {
                    Owner->FlushAgain_ = false;
                    co_return Prism::Fault::Failure{};
                }
                Owner->Inflight_.clear();
                Owner->Inflight_.swap(Owner->Batch_);
                Owner->Batch_.reserve(BatchThreshold);
                std::size_t Offset = 0;
                while (Offset < Owner->Inflight_.size())
                {
                    const auto Chunk = std::span<const std::byte>(
                        Owner->Inflight_.data() + Offset, Owner->Inflight_.size() - Offset);
                    Prism::IoResult Written;
                    try
                    {
                        Written = co_await WriteWire(Owner, Chunk);
                    }
                    catch (...)
                    {
                        co_return WriterFailureFromException(std::current_exception());
                    }
                    if (Written.Failure.Failed())
                    {
                        co_return Written.Failure;
                    }
                    if (Written.Bytes == 0)
                    {
                        co_return Prism::Fault::Failure{Prism::Fault::Code::IoError};
                    }
                    Offset += Written.Bytes;
                }
                // 冲刷期间到达的追加属于下一轮；没有追加才真正结束。
                if (!Owner->FlushAgain_ && Owner->Batch_.empty())
                {
                    co_return Prism::Fault::Failure{};
                }
                Owner->FlushAgain_ = false;
            }
        }

        Prism::SharedTransmission Stream_;
        std::unique_ptr<Prism::Transport::IByteStream> Fast_;
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks_;
        Prism::Lifecycle::TaskIdentity Identity_;
        Prism::Fault::Failure FirstFailure_;
        std::shared_ptr<Prism::Transport::IByteStream> Plane_;
        std::vector<std::byte> Batch_;
        std::vector<std::byte> Inflight_;
        bool Closed_{false};
        /** @brief 冲刷串行化守卫：true 时并发冲刷只登记 FlushAgain_ 并退出，由在途冲刷收口。 */
        bool Flushing_{false};
        bool FlushAgain_{false};

        // 满数据帧 wire 是 65535+7=65542 字节：阈值对齐后整帧满批立即同步冲刷，
        // 不让数据被推迟一拍；较小的尾帧/混合帧则靠延迟冲刷合并。
        static constexpr std::size_t BatchThreshold = 65542U;
        /** @brief relay 窗口批次的内存硬顶：256KiB 窗口满载即冲刷，绝不无界增长。 */
        static constexpr std::size_t BatchWindowLimit = 256U * 1024U + 64U;
    };
} // namespace Prism::Anytls::Detail
