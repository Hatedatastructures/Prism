/** @file TlsInput.hpp @brief 交付 TLS 密文；纯字节链可直写叶 socket，读始终经 Connector。 */
#pragma once

#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Detail/DirectTlsByteStream.hpp>
#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/Io/Completion.hpp>
#include <Prism/Transport/Preview.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/Replay.hpp>

#include <boost/asio/async_result.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/strand.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <type_traits>
#include <utility>

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

namespace Prism::Transport::Detail
{
    /**
     * @brief SSL 密文消费边界；写可在已知纯字节链直写叶 socket，读始终保持 Connector 预留。
     * @details 本对象由 TlsEngine 独占，借用同一 engine 内稳定的 Connector。每次 buffer 借用止于
     *          completion。fallback 操作真实完成后才在下一 executor turn 探测一次完整可见链；只有
     *          Preview、已提交 Replay 和 Reliable 组成的纯字节链取得写专用 RelayStream lease。任一
     *          不透明层都保持 Connector 的读写、预读、终态和载体预约，且探测不会与触发它的 fallback
     *          I/O 竞争。lease 递归持有各层 IoSequence，阻止 ReleaseSocket 和常规写重入；读继续经
     *          Connector 消费预读和终态。各层 Close 会撤销空闲预约，在途直接写真实退出后释放槽位。
     *          SSL 必须先消费正字节密文，才可报告同次读取的错误，
     *          因此保留原 native category/value，在后继非空输入请求中交付终态。
     *          EOF/reset 保持 sticky；取消仅交付一次。空请求不消费挂起的终态。
     *          超时、allocator、取消槽和关联 executor 沿所选路径传递；本层不负责半关闭或最终 Close。
     *          所有调用和完成均在 engine strand 上串行，读写方向允许同时挂起。
     */
    class TlsInput final
    {
    public:
        using executor_type = Net::any_io_executor;

        /** @brief 借用 engine 内的 Connector，并固定同一 engine 的串行执行域。 */
        TlsInput(Connector& Next, executor_type Executor)
            : Next_(Next), Executor_(std::move(Executor)),
              Probe_(std::make_shared<DirectProbe>(Next.Transmission(), Executor_))
        {
            if (Probe_->Root->Executor().target<Net::strand<Net::any_io_executor>>())
                Probe_->Io = FindDirect(*Probe_->Root, Probe_->Leaf, Probe_->View);
        }
        ~TlsInput()
        {
            Probe_->Alive.store(false, std::memory_order_release);
        }
        TlsInput(const TlsInput&) = delete;
        auto operator=(const TlsInput&) -> TlsInput& = delete;

        [[nodiscard]] auto get_executor() const noexcept -> executor_type
        {
            return Executor_;
        }
        [[nodiscard]] auto HasDirectWriteLease() const noexcept -> bool
        {
            return Probe_->View != nullptr;
        }
        /** @brief 通用数据面独占 engine 后禁止旧的延迟直写探测。 */
        [[nodiscard]] auto SealGenericDataPlane() noexcept -> bool
        {
            Probe_->Alive.store(false, std::memory_order_release);
            return !Probe_->Io && Probe_->FallbackActive == 0;
        }
        /** @brief 原生数据面取得租约后禁止旧的延迟探测重新进入。 */
        auto SealNativeDataPlane() noexcept -> void
        {
            Probe_->Alive.store(false, std::memory_order_release);
        }
        /** @brief 为一次 TLS 操作递归 pin 所有直写层；未启用直写时返回空。 */
        [[nodiscard]] auto AcquireOperationLease() -> std::shared_ptr<void>
        {
            return Probe_->View ? Probe_->View->AcquireOperationLease() : std::shared_ptr<void>{};
        }

        /** @brief 将完整已知纯字节链从写租约升级为可撤销双向租约；失败不消费预读。 */
        [[nodiscard]] auto TakeDuplexLease(Reliable* ExpectedLeaf) noexcept -> std::unique_ptr<IByteStream>
        {
            try
            {
                if (!ExpectedLeaf || ReadFailure_ || Probe_->FallbackActive != 0 ||
                    !Probe_->Alive.load(std::memory_order_acquire))
                    return {};
                if (!Probe_->Io)
                {
                    Probe_->Leaf = nullptr;
                    Probe_->View = nullptr;
                    Probe_->Io = FindDirect(*Probe_->Root, Probe_->Leaf, Probe_->View);
                }
                if (!Probe_->View || Probe_->Leaf != ExpectedLeaf || !Probe_->View->TryUpgradeToDuplex())
                    return {};
                Probe_->View = nullptr;
                Probe_->Leaf = nullptr;
                return std::move(Probe_->Io);
            }
            catch (...) { return {}; }
        }

        /** @brief 先交付正字节密文，再在下一次非空输入交付随附错误。 */
        template <class Buffers, class Token>
        auto async_read_some(const Buffers& Sequence, Token&& Callback)
        {
            return Net::async_initiate<Token, void(boost::system::error_code, std::size_t)>(
                ReadInitiation<Buffers>{this, Sequence}, Callback);
        }

        /** @brief 写方向原样委托，保留字节计数、错误和完成关联属性。 */
        template <class Buffers, class Token>
        auto async_write_some(const Buffers& Sequence, Token&& Callback)
        {
            if (Probe_->View)
            {
                return Net::async_initiate<Token, void(boost::system::error_code, std::size_t)>(
                    DirectWriteInitiation<Buffers>{this, Sequence}, Callback);
            }
            return Net::async_initiate<Token, void(boost::system::error_code, std::size_t)>(
                WriteInitiation<Buffers>{this, Sequence}, Callback);
        }

    private:
        /** @brief 延迟直连探测的共享状态；posted 任务只持有本状态，不捕获 TlsInput 裸指针。 */
        struct DirectProbe final
        {
            DirectProbe(Transmission& Root, const executor_type& Executor)
                : Root(Root.shared_from_this()), Executor(Executor)
            {
            }

            SharedTransmission Root;
            executor_type Executor;
            std::unique_ptr<IByteStream> Io;
            Reliable* Leaf{nullptr};
            DirectTlsByteStream* View{nullptr};
            std::size_t FallbackActive{0};
            std::atomic_bool Alive{true};
            bool Scheduled{false};
        };

        /** @brief 只接受空闲的完整已知纯字节链；写用 lease 递归 pin 各层，读仍走 Connector。 */
        [[nodiscard]] static auto FindDirect(Transmission& Root,
            Reliable*& Leaf, DirectTlsByteStream*& View) noexcept -> std::unique_ptr<IByteStream>
        {
            try
            {
                auto* Current = &Root;
                Reliable* FoundLeaf = nullptr;
                while (Current)
                {
                    auto* Candidate = dynamic_cast<Reliable*>(Current);
                    if (Candidate)
                        FoundLeaf = Candidate;
                    const bool KnownByteLayer = dynamic_cast<PreviewTransport*>(Current) ||
                        dynamic_cast<ReplayTransmission*>(Current) || Candidate;
                    if (!KnownByteLayer)
                        return {};
                    Current = Current->NextLayer();
                }
                if (!FoundLeaf)
                    return {};
                auto Stream = Root.AcquireRelayStream();
                auto* Direct = dynamic_cast<DirectTlsByteStream*>(Stream.get());
                if (!Direct || !Direct->PrepareWriteOnlyLease())
                    return {};
                Leaf = FoundLeaf;
                View = Direct;
                return Stream;
            }
            catch (...)
            {
                return {};
            }
        }

        /** @brief 每个活动周期最多排队一次探测；成功取得 lease 后不再重复。 */
        auto ScheduleDirectProbe() -> void
        {
            if (Probe_->Io || Probe_->Scheduled || !Probe_->Alive.load(std::memory_order_acquire) ||
                Probe_->FallbackActive != 0)
                return;
            Probe_->Scheduled = true;
            auto State = Probe_;
            Net::post(Executor_,
                [State]
                {
                    State->Scheduled = false;
                    if (!State->Alive.load(std::memory_order_acquire) || State->Io ||
                        State->FallbackActive != 0)
                        return;
                    if (State->Root->Executor().target<Net::strand<Net::any_io_executor>>())
                        State->Io = FindDirect(*State->Root, State->Leaf, State->View);
                });
        }

        auto BeginFallback() noexcept -> void
        {
            ++Probe_->FallbackActive;
        }

        auto EndFallback() noexcept -> void
        {
            if (Probe_->FallbackActive != 0)
                --Probe_->FallbackActive;
            ScheduleDirectProbe();
        }

        template <class Handler>
        class ReadReady final : public AssociatedCompletion<Handler>
        {
        public:
            ReadReady(Handler Callback, const boost::system::error_code Error)
                : AssociatedCompletion<Handler>(std::move(Callback)), Error_(Error)
            {
            }
            auto operator()() -> void
            {
                std::move(this->Handler_)(Error_, std::size_t{0});
            }

        private:
            boost::system::error_code Error_;
        };

        template <class Handler>
        class ReadCompletion final : public AssociatedCompletion<Handler>
        {
        public:
            ReadCompletion(TlsInput* Owner, Handler Callback)
                : AssociatedCompletion<Handler>(std::move(Callback)), Owner_(Owner)
            {
            }
            auto operator()(boost::system::error_code Error, const std::size_t Bytes) -> void
            {
                if (HasTerminalBytes(Error, Bytes))
                {
                    Owner_->ReadFailure_ = Error;
                    Error.clear();
                }
                Owner_->EndFallback();
                std::move(this->Handler_)(Error, Bytes);
            }

        private:
            TlsInput* Owner_;
        };

        template <class Handler>
        class WriteCompletion final : public AssociatedCompletion<Handler>
        {
        public:
            WriteCompletion(TlsInput* Owner, Handler Callback)
                : AssociatedCompletion<Handler>(std::move(Callback)), Owner_(Owner)
            {
            }
            auto operator()(const boost::system::error_code Error, const std::size_t Bytes) -> void
            {
                Owner_->EndFallback();
                std::move(this->Handler_)(Error, Bytes);
            }

        private:
            TlsInput* Owner_;
        };

        template <class Buffers>
        struct DirectWriteInitiation
        {
            TlsInput* Owner;
            Buffers Sequence;
            using executor_type = Net::any_io_executor;
            [[nodiscard]] auto get_executor() const noexcept -> executor_type
            {
                return Owner->Executor_;
            }

            template <class Handler>
            auto operator()(Handler&& Callback) -> void
            {
                auto* View = Owner->Probe_->View;
                if (!View)
                {
                    Owner->Next_.async_write_some(Sequence, std::forward<Handler>(Callback));
                    return;
                }
                auto* Leaf = Owner->Probe_->Leaf;
                if (!Leaf->HasActiveDirectOperation())
                {
                    auto Rejected = std::forward<Handler>(Callback);
                    Net::post(Owner->Executor_, [RejectedHandler = std::move(Rejected)]() mutable
                        { RejectedHandler(Net::error::operation_aborted, std::size_t{0}); });
                    return;
                }
                Leaf->NativeSocket().async_write_some(Sequence, std::forward<Handler>(Callback));
            }
        };

        template <class Buffers>
        struct ReadInitiation
        {
            TlsInput* Owner;
            Buffers Sequence;
            using executor_type = Net::any_io_executor;
            [[nodiscard]] auto get_executor() const noexcept -> executor_type
            {
                return Owner->Executor_;
            }

            template <class Handler>
            auto operator()(Handler&& Callback) -> void
            {
                if (Owner->HasPendingFailure(Sequence))
                {
                    const auto Error = Owner->ReadFailure_;
                    if (Error == Net::error::operation_aborted)
                        Owner->ReadFailure_.clear();
                    Net::post(Owner->Executor_,
                        ReadReady<std::decay_t<Handler>>(std::forward<Handler>(Callback), Error));
                    return;
                }
                Owner->BeginFallback();
                try
                {
                    Owner->Next_.async_read_some(Sequence,
                        ReadCompletion<std::decay_t<Handler>>(Owner, std::forward<Handler>(Callback)));
                }
                catch (...)
                {
                    Owner->EndFallback();
                    throw;
                }
            }
        };

        template <class Buffers>
        struct WriteInitiation
        {
            TlsInput* Owner;
            Buffers Sequence;
            using executor_type = Net::any_io_executor;
            [[nodiscard]] auto get_executor() const noexcept -> executor_type
            {
                return Owner->Executor_;
            }

            template <class Handler>
            auto operator()(Handler&& Callback) -> void
            {
                Owner->BeginFallback();
                try
                {
                    Owner->Next_.async_write_some(Sequence,
                        WriteCompletion<std::decay_t<Handler>>(Owner, std::forward<Handler>(Callback)));
                }
                catch (...)
                {
                    Owner->EndFallback();
                    throw;
                }
            }
        };

        [[nodiscard]] static auto HasTerminalBytes(const boost::system::error_code& Error,
            const std::size_t Bytes) noexcept -> bool
        {
            return Bytes != 0 && static_cast<bool>(Error);
        }

        template <class Buffers>
        [[nodiscard]] auto HasPendingFailure(const Buffers& Sequence) const noexcept -> bool
        {
            return static_cast<bool>(ReadFailure_) && Net::buffer_size(Sequence) != 0;
        }

        Connector& Next_;
        executor_type Executor_;
        std::shared_ptr<DirectProbe> Probe_;
        boost::system::error_code ReadFailure_;
    };

} // namespace Prism::Transport::Detail
