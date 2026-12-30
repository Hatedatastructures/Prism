/**
 * @file BoundTransport.cpp
 * @brief 协议绑定载体的传输包装与 I/O 预约。
 */
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Common/Provider/BindLifecycle.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>

#include <exception>
#include <memory>
#include <new>
#include <utility>

namespace Prism::Protocols
{
    namespace
    {
        /**
         * @brief 检查当前线程是否位于所给执行器的执行域。
         * @param Executor 待检查的原执行器。
         * @return 已知执行器正在当前线程运行时为 true，否则为 false。
         */
        [[nodiscard]] auto IsBoundWorker(const Net::any_io_executor& Executor) noexcept
            -> bool
        {
            return Prism::Executor::RunningInThisThreadOrIo(Executor);
        }

        /** @brief 零 co_spawn 直接转发 I/O 完成回调，并在回调或析构时归还 Activity I/O 预约。 */
        struct ForwardIo final
        {
            using Completion = Prism::IoTransport::Completion;
            using executor_type = Completion::executor_type;
            using allocator_type = Completion::allocator_type;
            using cancellation_slot_type = Completion::cancellation_slot_type;

            BindLifecycle::SharedActivity Activity;
            Prism::SharedIoTransport Carrier;
            Completion Callback;

            ForwardIo(BindLifecycle::SharedActivity ActivityValue, Prism::SharedIoTransport CarrierValue,
                Completion CallbackValue) noexcept
                : Activity(std::move(ActivityValue)), Carrier(std::move(CarrierValue)),
                  Callback(std::move(CallbackValue))
            {
            }

            ForwardIo(ForwardIo&&) noexcept = default;
            auto operator=(ForwardIo&&) noexcept -> ForwardIo& = default;
            ForwardIo(const ForwardIo&) = delete;
            auto operator=(const ForwardIo&) -> ForwardIo& = delete;

            ~ForwardIo() noexcept
            {
                if (Activity)
                    Activity->EndIo();
            }

            [[nodiscard]] auto get_executor() const noexcept -> executor_type
            {
                return Callback.get_executor();
            }
            [[nodiscard]] auto get_allocator() const noexcept -> allocator_type
            {
                return Callback.get_allocator();
            }
            [[nodiscard]] auto get_cancellation_slot() const noexcept -> cancellation_slot_type
            {
                return Callback.get_cancellation_slot();
            }

            auto operator()(Prism::IoResult Result)
                -> void
            {
                auto LocalCallback = std::move(Callback);
                Carrier.reset();
                if (auto LocalActivity = std::move(Activity))
                    LocalActivity->EndIo();
                std::move(LocalCallback)(Result);
            }
        };
    } // namespace

    [[nodiscard]] auto BoundTransport::Executor() const
        -> ExecutorType
    {
        return Activity_->Executor();
    }

    auto BoundTransport::StartRead(std::span<std::byte> Buffer, Completion Handler)
        -> void
    {
        if (RelayBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Prism::Fault::Code::WouldBlock}});
            return;
        }
        IoReservation Io(Activity_);
        if (Io.Activity->IsCloseRequested())
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), NotOpen());
            return;
        }
        auto Carrier = Io.Activity->Carrier();
        if (!Carrier)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), NotOpen());
            return;
        }
        auto* RawCarrier = Carrier.get();
        RawCarrier->ReadSome(Buffer,
            ForwardIo{std::move(Io.Activity), std::move(Carrier), std::move(Handler)});
    }

    auto BoundTransport::StartWrite(std::span<const std::byte> Buffer, Completion Handler)
        -> void
    {
        if (RelayBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Prism::Fault::Code::WouldBlock}});
            return;
        }
        IoReservation Io(Activity_);
        if (Io.Activity->IsCloseRequested())
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), NotOpen());
            return;
        }
        auto Carrier = Io.Activity->Carrier();
        if (!Carrier)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), NotOpen());
            return;
        }
        auto* RawCarrier = Carrier.get();
        RawCarrier->WriteSome(Buffer,
            ForwardIo{std::move(Io.Activity), std::move(Carrier), std::move(Handler)});
    }

    auto BoundTransport::StartWriteShutdown(Completion Handler)
        -> void
    {
        if (RelayBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Prism::Fault::Code::WouldBlock}});
            return;
        }
        IoReservation Io(Activity_);
        if (Io.Activity->IsCloseRequested())
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), NotOpen());
            return;
        }
        auto Carrier = Io.Activity->Carrier();
        if (!Carrier)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), NotOpen());
            return;
        }
        auto* RawCarrier = Carrier.get();
        RawCarrier->WriteShutdown(
            ForwardIo{std::move(Io.Activity), std::move(Carrier), std::move(Handler)});
    }

    [[nodiscard]] auto BoundTransport::RequiresExternalCloseReceipt() const noexcept
        -> bool
    {
        return true;
    }

    auto BoundTransport::SetTimeout(std::chrono::milliseconds Timeout)
        -> void
    {
        if (auto Value = Activity_->Carrier())
            Value->SetTimeout(Timeout);
    }

    [[nodiscard]] auto BoundTransport::IsOpen() const
        -> bool
    {
        auto Value = Activity_->Carrier();
        return Value && Value->IsOpen();
    }

    [[nodiscard]] auto BoundTransport::NextLayer() noexcept
        -> IoTransport*
    {
        return Activity_->Carrier().get();
    }

    [[nodiscard]] auto BoundTransport::NextLayer() const noexcept
        -> const IoTransport*
    {
        return Activity_->Carrier().get();
    }

    [[nodiscard]] auto BoundTransport::SnapshotTransferRead() const noexcept
        -> std::optional<TransferReadState>
    {
        return TransferReadState{};
    }

    BoundTransport::IoReservation::IoReservation(BindLifecycle::SharedActivity Value)
        : Activity(std::move(Value))
    {
        Activity->BeginIo();
    }

    BoundTransport::IoReservation::~IoReservation()
    {
        if (Activity)
            Activity->EndIo();
    }

    auto BoundTransport::NotOpen()
        -> Prism::IoResult
    {
        return Prism::IoResult{0, Prism::Fault::FromNative(Prism::make_error_code(Prism::Error::NotOpen))};
    }

    BoundTransport::BoundTransport(BindLifecycle::SharedActivity Activity)
        : Prism::IoTransport(Activity->Executor()), Activity_(std::move(Activity))
    {
        Activity_->AttachCloseReceipt(CloseReceipt());
    }

    BoundTransport::~BoundTransport() noexcept
    {
        (void)Activity_->RequestClose();
    }

    namespace
    {
        /** @brief 在转发期间持有载体并登记在途 I/O。 */
        class ForwardingReservation final
        {
        public:
            /**
             * @brief 持有载体并登记一次转发 I/O。
             * @param Activity 非空的绑定活动，按值接收共享所有权。
             * @param Carrier 按值接收共享所有权的载体。
             */
            ForwardingReservation(BindLifecycle::SharedActivity Activity, Prism::SharedIoTransport Carrier)
                : Activity_(std::move(Activity)), Carrier_(std::move(Carrier))
            {
                Activity_->BeginIo();
            }

            /** @brief 归还本次转发 I/O 预约。 */
            ~ForwardingReservation() noexcept
            {
                Activity_->EndIo();
            }

            /**
             * @brief 借用持有的载体。
             * @return 返回所持载体的指针，有效期受本预约的所有权约束。
             */
            [[nodiscard]] auto Carrier() const noexcept
                -> Prism::IoTransport*
            {
                return Carrier_.get();
            }

        private:
            /** @brief 为转发 I/O 保持绑定活动存活。 */
            BindLifecycle::SharedActivity Activity_;
            /** @brief 为转发期间保持载体存活。 */
            Prism::SharedIoTransport Carrier_;
        };
    } // namespace

    /** @brief binding 预约与下层直接流必须同寿命，避免载体在 relay 中途退休。 */
    class BoundTransport::RelayByteStream final : public Prism::Transport::ByteStream
    {
    public:
        /** @brief 保存转发操作的传输所有者和 I/O 序号。 */
        struct Input final
        {
            /** @brief 持有独占中继借用的传输对象。 */
            std::shared_ptr<BoundTransport> Owner;
            /** @brief 保留外层数据面操作顺序。 */
            IoSequence Sequence;
            /** @brief 保持绑定 I/O 预约及底层载体存活。 */
            Prism::SharedIoTransport Reservation;
            /** @brief 所借下层字节流的独占所有权。 */
            std::unique_ptr<Prism::Transport::ByteStream> Inner;
        };

        /**
         * @brief 接管中继期间需要的所有者与预约。
         * @param Value 按值移交的中继输入。
         */
        explicit RelayByteStream(Input Value)
            : Owner_(std::move(Value.Owner)), Sequence_(std::move(Value.Sequence)),
              Reservation_(std::move(Value.Reservation)), Inner_(std::move(Value.Inner))
        {
        }

        /** @brief 解除外层的中继借用标志。 */
        ~RelayByteStream() override
        {
            Owner_->RelayBorrowed_ = false;
        }

        /**
         * @brief 透传一次中继读取。
         * @param[out] Buffer 接收缓冲，须保持有效至协程结束。
         * @return 等待读取尝试，交付字节数和状态。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
            if (ReadActive_)
                co_return Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}};
            ReadActive_ = true;
            BusyReset Reset{ReadActive_};
            if (!Inner_)
                co_return Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}};
            co_return co_await Inner_->ReadSome(Buffer);
        }

        /**
         * @brief 透传一次中继写入。
         * @param Buffer 输入缓冲，须保持有效且不变至协程结束。
         * @return 等待写入尝试，交付字节数和状态。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
            if (WriteActive_)
                co_return Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}};
            WriteActive_ = true;
            BusyReset Reset{WriteActive_};
            if (!Inner_)
                co_return Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}};
            co_return co_await Inner_->WriteSome(Buffer);
        }

        /**
         * @brief 透传中继流的写半关闭。
         * @return 等待关闭尝试；成功无值，失败返回错误。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            if (WriteActive_)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            WriteActive_ = true;
            BusyReset Reset{WriteActive_};
            if (!Inner_)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            co_return co_await Inner_->ShutdownWrite();
        }

        /**
         * @brief 查询外层载体的执行器。
         * @return 中继传输对象的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Owner_->Executor();
        }

    private:
        /** @brief 在作用域退出时释放转发操作的忙碌标志。 */
        struct BusyReset final
        {
            /** @brief 借用的当前方向忙碌标志。 */
            bool& Active;

            /** @brief 作用域退出时清除忙碌标志。 */
            ~BusyReset()
            {
                Active = false;
            }
        };

        /** @brief 持有外层传输对象。 */
        std::shared_ptr<BoundTransport> Owner_;
        /** @brief 外层数据面顺序预约。 */
        IoSequence Sequence_;
        /** @brief 绑定 I/O 预约及底层载体的共享所有权。 */
        Prism::SharedIoTransport Reservation_;
        /** @brief 下层独占中继流。 */
        std::unique_ptr<Prism::Transport::ByteStream> Inner_;
        /** @brief 是否已有中继读取在途。 */
        bool ReadActive_{false};
        /** @brief 是否已有中继写入或写半关闭在途。 */
        bool WriteActive_{false};
    };

    auto BoundTransport::AcquireRelayStream()
        -> std::unique_ptr<Prism::Transport::ByteStream>
    {
        try
        {
            if (RelayBorrowed_ || !Activity_->Carrier() || Activity_->IsCloseRequested() ||
                !IsBoundWorker(Executor()) || !IoIdle())
                return {};
            auto BoundOwner = Owner();
            if (!BoundOwner)
                return {};
            auto Sequence = AcquireIoSequence();
            if (!Sequence)
                return {};
            auto Reservation = AcquireTransferNext();
            if (!Reservation)
                return {};
            auto Inner = Reservation->AcquireRelayStream();
            if (!Inner || Inner->Executor() != Executor())
                return {};
            auto Input = RelayByteStream::Input{std::move(BoundOwner), std::move(*Sequence),
                std::move(Reservation), std::move(Inner)};
            auto Stream = std::make_unique<RelayByteStream>(std::move(Input));
            RelayBorrowed_ = true;
            return Stream;
        }
        catch (...)
        {
            return {};
        }
    }

    auto BoundTransport::AcquireTransferNext() noexcept
        -> Prism::SharedIoTransport
    {
        if (RelayBorrowed_ || Activity_->IsCloseRequested())
            return {};
        auto Carrier = Activity_->Carrier();
        if (!Carrier)
            return {};
        try
        {
            auto Reservation = std::make_shared<ForwardingReservation>(Activity_, std::move(Carrier));
            if (Activity_->IsCloseRequested())
                return {};
            return Prism::SharedIoTransport(Reservation, Reservation->Carrier());
        }
        catch (const std::bad_alloc&)
        {
            return {};
        }
    }

    [[nodiscard]] auto BoundTransport::OnClose()
        -> ControlResult
    {
        (void)Owner();
        return Activity_->RequestClose();
    }

    [[nodiscard]] auto BoundTransport::OnCancel()
        -> ControlResult
    {
        (void)Owner();
        auto Value = Activity_->Carrier();
        if (!Value)
            return {};
        return Value->Cancel();
    }

    [[nodiscard]] auto BoundTransport::Owner()
        -> std::shared_ptr<BoundTransport>
    {
        auto Value = std::static_pointer_cast<BoundTransport>(IoTransport::shared_from_this());
        return Value;
    }
} // namespace Prism::Protocols
