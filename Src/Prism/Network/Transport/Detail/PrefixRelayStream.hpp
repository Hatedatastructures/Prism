/**
 * @file PrefixRelayStream.hpp
 * @brief 预读与回放载体共享的可撤销中继字节流模板。
 */
#pragma once

#include <Prism/Contracts/Io/Result.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/Detail/IoLease.hpp>
#include <Prism/Network/Transport/Detail/Tls/Direct.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <utility>

namespace Prism::Transport::Detail
{
    namespace Net = boost::asio;

    /**
     * @brief 判断当前线程是否运行在载体对应的 strand 或 io_context 执行域。
     * @param Executor 待检查的类型擦除执行器。
     * @return 当前线程运行在该执行域时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto IsPrefixStreamWorker(const Net::any_io_executor& Executor) noexcept
        -> bool
    {
        return Prism::Executor::RunningInThisThreadOrIo(Executor);
    }

    /**
     * @brief 为预读层和回放层提供统一的可撤销中继流与 TlsDirect 适配实现。
     * @tparam Owner 所属载体类型。
     * @tparam Lease 可撤销中继租约类型。
     * @tparam Derived 提供策略静态方法的派生类（CRTP）。
     */
    template <class OwnerT, class LeaseT, class Derived>
    class PrefixRelayByteStream : public ByteStream, public TlsDirect
    {
    public:
        /** @brief 所属载体类型。 */
        using OwnerType = OwnerT;
        /** @brief 可撤销中继租约类型。 */
        using LeaseType = LeaseT;

        /**
         * @brief 接管载体、中继租约和下层字节流。
         * @param Owner 借用期间持有的载体。
         * @param Lease 管理撤销和在途计数的租约。
         * @param Inner 下层字节流。
         */
        PrefixRelayByteStream(std::shared_ptr<OwnerType> Owner, std::shared_ptr<LeaseType> Lease,
            std::unique_ptr<ByteStream> Inner)
            : Owner_(std::move(Owner)), Lease_(std::move(Lease)), Inner_(std::move(Inner)),
              InnerDirect_(dynamic_cast<TlsDirect*>(Inner_.get()))
        {
        }

        /** @brief 清除载体借用标志并释放已固定的下层直通流。 */
        ~PrefixRelayByteStream() override
        {
            Derived::OnDestroy(*Owner_);
            if (DuplexPinned_)
            {
                Inner_.reset();
            }
        }

        /** @brief 优先交付前缀与粘滞终态，否则读取下层字节流。 */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (Lease_->IsRevoked())
                co_return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (ReadActive_)
                co_return Prism::IoResult{0, {Fault::Code::WouldBlock}};
            ReadActive_ = true;
            Lease_->Begin();
            BusyReset Reset{ReadActive_, *Lease_};
            if (Buffer.empty())
                co_return Prism::IoResult{};
            if (const auto PrefixResult = Derived::TryReadPrefix(*Owner_, Buffer))
                co_return *PrefixResult;
            if (!Inner_)
                co_return Prism::IoResult{0, {Fault::Code::InvalidArgument}};
            co_return co_await Inner_->ReadSome(Buffer);
        }

        /** @brief 校验写入准入并向下层字节流写入。 */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (Lease_->IsRevoked())
                co_return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (WriteActive_)
                co_return Prism::IoResult{0, {Fault::Code::WouldBlock}};
            WriteActive_ = true;
            Lease_->Begin();
            BusyReset Reset{WriteActive_, *Lease_};
            if (!Derived::PrepareWrite(*Owner_) || !Inner_)
                co_return Prism::IoResult{0, {Fault::Code::InvalidArgument}};
            co_return co_await Inner_->WriteSome(Buffer);
        }

        /** @brief 在所属执行域内同步消费前缀或直通下层同步读取，免去协程帧分配。 */
        [[nodiscard]] auto TryReadSomeSync(std::span<std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult> override
        {
            if (Lease_->IsRevoked())
                return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (ReadActive_)
                return Prism::IoResult{0, {Fault::Code::WouldBlock}};
            if (!IsPrefixStreamWorker(Owner_->Executor()))
                return std::nullopt;
            if (Buffer.empty())
                return Prism::IoResult{};
            ReadActive_ = true;
            Lease_->Begin();
            BusyReset Reset{ReadActive_, *Lease_};
            if (const auto PrefixResult = Derived::TryReadPrefix(*Owner_, Buffer))
                return *PrefixResult;
            if (!Inner_)
                return Prism::IoResult{0, {Fault::Code::InvalidArgument}};
            return Inner_->TryReadSomeSync(Buffer);
        }

        /** @brief 在所属执行域内直通下层同步写入，免去协程帧分配。 */
        [[nodiscard]] auto TryWriteSomeSync(std::span<const std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult> override
        {
            if (Lease_->IsRevoked())
                return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (WriteActive_)
                return Prism::IoResult{0, {Fault::Code::WouldBlock}};
            if (!IsPrefixStreamWorker(Owner_->Executor()))
                return std::nullopt;
            WriteActive_ = true;
            Lease_->Begin();
            BusyReset Reset{WriteActive_, *Lease_};
            if (!Derived::PrepareWrite(*Owner_) || !Inner_)
                return Prism::IoResult{0, {Fault::Code::InvalidArgument}};
            return Inner_->TryWriteSomeSync(Buffer);
        }

        /** @brief 校验半关闭准入并向下层提交写半关闭。 */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return std::unexpected(Fault::Failure{Fault::Code::Canceled});
            if (Lease_->IsRevoked())
                co_return std::unexpected(Fault::Failure{Fault::Code::Canceled});
            if (WriteActive_)
                co_return std::unexpected(Fault::Failure{Fault::Code::WouldBlock});
            WriteActive_ = true;
            Lease_->Begin();
            BusyReset Reset{WriteActive_, *Lease_};
            if (!Derived::CanShutdownWrite(*Owner_) || !Inner_)
                co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
            co_return co_await Inner_->ShutdownWrite();
        }

        /** @brief 返回所属载体的执行器。 */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Owner_->Executor();
        }

        /** @brief 查询下层直通能力的 TCP 叶子。 */
        [[nodiscard]] auto Leaf() noexcept
            -> Reliable* override
        {
            auto* Inner = dynamic_cast<TlsDirect*>(Inner_.get());
            if (Inner)
            {
                return Inner->Leaf();
            }
            return nullptr;
        }

        /** @brief 将中继租约降级为仅写借用。 */
        [[nodiscard]] auto PrepareWriteOnlyLease() noexcept
            -> bool override
        {
            if (Lease_->IsRevoked())
                return false;
            auto* Inner = dynamic_cast<TlsDirect*>(Inner_.get());
            if (!Inner || !Inner->PrepareWriteOnlyLease())
                return false;
            Lease_->ReleaseReservation();
            Derived::SetWriteOnly(*Owner_);
            return true;
        }

        /** @brief 从仅写借用升级回双向中继借用。 */
        [[nodiscard]] auto TryUpgradeToDuplex() noexcept
            -> bool override
        {
            try
            {
                if (!Derived::CanUpgradeToDuplex(*Owner_) || !Lease_->CanRestoreReservation())
                    return false;
                auto Reservation = Derived::AcquireSequence(*Owner_);
                auto* Inner = dynamic_cast<TlsDirect*>(Inner_.get());
                if (!Reservation || !Inner || !Inner->TryUpgradeToDuplex())
                    return false;
                Lease_->RestoreReservation(std::move(*Reservation));
                DuplexPinned_ = true;
                Derived::SetDuplex(*Owner_);
                return true;
            }
            catch (...)
            {
                return false;
            }
        }

        /** @brief 查询双向直通借用是否仍有效。 */
        [[nodiscard]] auto IsDuplexValid() const noexcept
            -> bool override
        {
            return DuplexPinned_ && !Lease_->IsRevoked() && InnerDirect_ && InnerDirect_->IsDuplexValid();
        }

        /** @brief 同时取得本层与下层的操作预约。 */
        [[nodiscard]] auto AcquireOperationLease()
            -> std::shared_ptr<void> override
        {
            if (Lease_->IsRevoked() || !InnerDirect_)
                return {};
            auto Own = Derived::AcquireSequence(*Owner_);
            if (!Own)
                return {};
            auto Child = InnerDirect_->AcquireOperationLease();
            if (!Child)
                return {};
            using SequenceType = std::decay_t<decltype(*Own)>;
            return std::make_shared<OperationActivity<SequenceType>>(std::move(*Own), std::move(Child));
        }

        /** @brief 在已固定的双向租约上零分配转发叶直通操作登记。 */
        [[nodiscard]] auto TryBeginDuplexOperation() noexcept
            -> bool override
        {
            if (!IsDuplexValid() || !InnerDirect_)
                return false;
            return InnerDirect_->TryBeginDuplexOperation();
        }

        /** @brief 转发归还叶直通操作计数。 */
        auto EndDuplexOperation() noexcept
            -> void override
        {
            if (InnerDirect_)
                InnerDirect_->EndDuplexOperation();
        }

    private:
        /** @brief 共同持有本层与下层操作的活动预约。 */
        template <class Sequence>
        class OperationActivity final
        {
        public:
            OperationActivity(Sequence Own, std::shared_ptr<void> Child)
                : Own_(std::move(Own)), Child_(std::move(Child))
            {
            }

        private:
            Sequence Own_;
            std::shared_ptr<void> Child_;
        };

        /** @brief 离开操作作用域时清除方向忙标志并通知租约。 */
        struct BusyReset final
        {
            bool& Active;
            LeaseType& Lease;

            ~BusyReset()
            {
                Active = false;
                Lease.End();
            }
        };

        std::shared_ptr<OwnerType> Owner_;
        std::shared_ptr<LeaseType> Lease_;
        std::unique_ptr<ByteStream> Inner_;
        TlsDirect* InnerDirect_{nullptr};
        bool DuplexPinned_{false};
        bool ReadActive_{false};
        bool WriteActive_{false};
    };
} // namespace Prism::Transport::Detail
