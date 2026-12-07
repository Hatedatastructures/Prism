/**
 * @file Owner.hpp
 * @brief Trojan、VLESS 与 VMess provider binding 的准入和聚合退休 owner。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Protocols/Common/ProtocolAction.hpp>
#include <Prism/Protocols/Common/Provider/Lifecycle/Retirement.hpp>
#include <Prism/Protocols/Transport/Mux/RootBind.hpp>

#include <boost/asio/this_coro.hpp>

#include <algorithm>
#include <atomic>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace Prism::Protocols
{
    /**
     * @brief 各 configured provider 共用的准入 gate、活动票据目录与 mux root owner。
     * @tparam BindingMaterial 绑定使用的共享配置材料。
     * @details 资源实体退休后才清空材料。
     * @note 普通接入拒绝由该次 Accept 返回，不作为绑定关闭错误。
     */
    template <class BindingMaterial>
    class ProviderLife final
    {
    public:
        /** @brief 与绑定材料关联的会话退休票据类型。 */
        using Ticket = ProviderRetire<BindingMaterial>;

        /** @brief 持有一次接入预约及其退休票据。 */
        class AcceptAttempt final
        {
        public:
            /**
             * @brief 转移接入预约及其票据。
             * @param Other 被移出的接入尝试。
             */
            AcceptAttempt(AcceptAttempt&& Other) noexcept
                : Ticket_(std::exchange(Other.Ticket_, {})), Reservation_(std::move(Other.Reservation_))
            {
                Other.Reservation_.reset();
            }

            /**
             * @brief 禁止复制接入预约。
             * @param 1 不支持复制的来源。
             */
            AcceptAttempt(const AcceptAttempt&) = delete;

            /**
             * @brief 禁止移动赋值接入预约。
             * @param 1 不支持赋值的来源。
             * @return 该操作已禁用，不会返回。
             */
            auto operator=(AcceptAttempt&&) noexcept -> AcceptAttempt& = delete;

            /**
             * @brief 禁止复制赋值接入预约。
             * @param 1 不支持赋值的来源。
             * @return 该操作已禁用，不会返回。
             */
            auto operator=(const AcceptAttempt&) -> AcceptAttempt& = delete;

            /** @brief 未完成时请求关闭、归还预约并安排退休重试。 */
            ~AcceptAttempt() noexcept
            {
                if (!Reservation_)
                {
                    return;
                }
                Ticket_->RequestClose();
                Ticket_->FinishAccept();
                Reservation_->Complete();
                Reservation_.reset();
                Ticket_->RetainAndRetry();
                Ticket_->CompleteAcceptAttempt();
            }

            /**
             * @brief 获取本次接入的退休票据。
             * @return 与接入尝试共享所有权的票据。
             */
            [[nodiscard]] auto Owner() const noexcept
                -> std::shared_ptr<Ticket>
            {
                return Ticket_;
            }

            /** @brief 标记协议接入部分完成。 */
            auto FinishProtocol() noexcept
                -> void
            {
                if (Ticket_)
                {
                    Ticket_->FinishAccept();
                }
            }

            /** @brief 完成协议接入并归还本次预约。 */
            auto Complete() noexcept
                -> void
            {
                if (Reservation_)
                {
                    FinishProtocol();
                    Reservation_->Complete();
                    Reservation_.reset();
                    Ticket_->CompleteAcceptAttempt();
                }
            }

        private:
            friend class ProviderLife;

            /**
             * @brief 接管票据和准入预约。
             * @param Value 本次接入使用的共享票据。
             * @param Reservation 待接管的准入预约。
             */
            AcceptAttempt(std::shared_ptr<Ticket> Value,
                Prism::Protocols::ProtocolAction::Reservation Reservation)
                : Ticket_(std::move(Value)), Reservation_(std::move(Reservation))
            {
            }

            /** @brief 本次接入持有的会话退休票据。 */
            std::shared_ptr<Ticket> Ticket_;
            /** @brief 尚未归还的准入预约。 */
            std::optional<Prism::Protocols::ProtocolAction::Reservation> Reservation_;
        };

        /**
         * @brief 以共享绑定材料创建生命周期 owner。
         * @param MaterialValue 绑定材料，不可为空。
         */
        explicit ProviderLife(std::shared_ptr<const BindingMaterial> MaterialValue)
            : Material_(MaterialValue), Generation_(MaterialValue->Generation),
              UseState_(MaterialValue->GenerationUseState),
              Admissions_(std::make_shared<ProtocolAction>(MaterialValue->Executor)),
              RouteBindings_(std::make_shared<ProtocolAction>(MaterialValue->Executor))
        {
        }

        /**
         * @brief 禁止复制提供者生命周期 owner。
         * @param 1 不支持复制的来源。
         */
        ProviderLife(const ProviderLife&) = delete;

        /**
         * @brief 禁止复制赋值提供者生命周期 owner。
         * @param 1 不支持赋值的来源。
         * @return 该操作已禁用，不会返回。
         */
        auto operator=(const ProviderLife&) -> ProviderLife& = delete;

        /** @brief 析构时请求关闭；资源排空须另行等待。 */
        ~ProviderLife() noexcept
        {
            Close();
        }

        /**
         * @brief 获取当前绑定材料。
         * @return 共享材料句柄；材料释放后为空。
         */
        [[nodiscard]] auto Material() const noexcept
            -> std::shared_ptr<const BindingMaterial>
        {
            return Material_.load(std::memory_order_acquire);
        }

        /**
         * @brief 获取当前代次使用状态。
         * @return 共享状态句柄；状态释放后为空。
         */
        [[nodiscard]] auto UseState() const noexcept
            -> std::shared_ptr<Prism::Foundation::GenerationUseState>
        {
            return UseState_.load(std::memory_order_acquire);
        }

        /**
         * @brief 为入站载体预约协议接入和退休票据。
         * @param Inbound 共享持有的入站载体。
         * @return 成功返回接入尝试；关闭、预约或材料获取失败时返回错误。
         */
        [[nodiscard]] auto Begin(Prism::SharedIoTransport Inbound)
            -> std::expected<AcceptAttempt, Prism::Fault::Failure>
        {
            if (!Inbound || Closed_.load(std::memory_order_acquire))
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            }
            auto Reservation = Admissions_->TryBegin();
            if (!Reservation)
            {
                return std::unexpected(Reservation.error());
            }
            auto MaterialValue = Material();
            auto UseState = UseState_.load(std::memory_order_acquire);
            if (!MaterialValue || !UseState)
            {
                Reservation->Complete();
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            }
            std::shared_ptr<Ticket> Session;
            try
            {
                Session =
                    std::make_shared<Ticket>(Inbound, MaterialValue, Prism::Foundation::GenerationUseLease{});
                Append(Session);
            }
            catch (...)
            {
                const auto Failure =
                    Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
                if (Session)
                {
                    Session->RecordFailure(Failure);
                    Session->RequestClose();
                    Session->FinishAccept();
                    Reservation->Complete();
                    Session->RetainAndRetry();
                    Session->CompleteAcceptAttempt();
                }
                else
                    Reservation->Complete();
                return std::unexpected(Failure);
            }
            auto UseLease = UseState->Acquire();
            if (!UseLease)
            {
                Session->RecordFailure(UseLease.error());
                Session->RequestClose();
                Session->FinishAccept();
                Reservation->Complete();
                Session->RetainAndRetry();
                Session->CompleteAcceptAttempt();
                return std::unexpected(UseLease.error());
            }
            Session->SetUseLease(std::move(*UseLease));
            if (Closed_.load(std::memory_order_acquire))
            {
                const auto Failure = Prism::Fault::Failure{Prism::Fault::Code::Canceled};
                Session->RecordFailure(Failure);
                Session->RequestClose();
                Session->FinishAccept();
                Reservation->Complete();
                Session->RetainAndRetry();
                Session->CompleteAcceptAttempt();
                return std::unexpected(Failure);
            }
            return AcceptAttempt(std::move(Session), std::move(*Reservation));
        }

        /**
         * @brief 登记监听前选中的 MUX 根绑定。
         * @param Mux 共享持有的根绑定。
         * @return 已登记且未关闭时返回 true，否则返回 false。
         */
        [[nodiscard]] auto AddMux(const std::shared_ptr<Prism::Mux::RootBind>& Mux)
            -> bool
        {
            if (!Mux || Mux->IsRetired())
            {
                return false;
            }
            auto Reservation = RouteBindings_->TryBegin();
            if (!Reservation)
            {
                Mux->Close();
                return false;
            }
            for (;;)
            {
                auto Current = Muxes_.load(std::memory_order_acquire);
                if (std::find(Current->begin(), Current->end(), Mux) != Current->end())
                {
                    Reservation->Complete();
                    return !Closed_.load(std::memory_order_acquire);
                }
                auto Next = std::make_shared<MuxList>(*Current);
                Next->push_back(Mux);
                if (!Muxes_.compare_exchange_weak(Current, std::const_pointer_cast<const MuxList>(Next),
                        std::memory_order_acq_rel, std::memory_order_acquire))
                {
                    continue;
                }
                const auto IsClosed = Closed_.load(std::memory_order_acquire);
                if (IsClosed)
                    Mux->Close();
                Reservation->Complete();
                return !IsClosed;
            }
        }

        /** @brief 封止新 Accept 并关闭每个已登记根和票据。 */
        auto Close() noexcept
            -> void
        {
            if (Closed_.exchange(true, std::memory_order_acq_rel))
            {
                return;
            }
            Admissions_->Seal();
            RouteBindings_->Seal();
            const auto Tickets = Tickets_.load(std::memory_order_acquire);
            for (const auto& TicketValue : *Tickets)
            {
                TicketValue->RequestClose();
                if (!TicketValue->IsRetired())
                {
                    TicketValue->RetainForOwnerRetry();
                    TicketValue->RequestOwnerRetirement();
                }
            }
            const auto Muxes = Muxes_.load(std::memory_order_acquire);
            for (const auto& Mux : *Muxes)
            {
                Mux->Close();
            }
        }

        /**
         * @brief 排空接入、会话和 MUX 根绑定。
         * @return 等待本轮排空；并发排空返回 Blocked，其他情况交付本轮结果或持久失败。
         * @note 调用方须持有本对象至等待结束；结果成功也须用 IsRetired 确认物理退休。
         * @note 排空期间禁用协程取消。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<ProviderRetirementResult>;

        /**
         * @brief 查询接入、根绑定和载体是否已物理退休。
         * @return 已关闭、材料已释放且资源已退休时返回 true，否则返回 false。
         * @note 不检查历史 Drain 结果。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool
        {
            return Closed_.load(std::memory_order_acquire) && !Material_.load(std::memory_order_acquire) &&
                IsPhysicallyRetired();
        }

        /**
         * @brief 查询已记录的持久关闭错误。
         * @return 已记录的失败；无失败时返回成功值。
         * @note 可重试的单轮取消不写入此值。
         */
        [[nodiscard]] auto DrainFailure() const noexcept
            -> Prism::Fault::Failure
        {
            return DrainFailure_.Load();
        }

    private:
        /** @brief 会话退休票据的快照类型。 */
        using TicketList = std::vector<std::shared_ptr<Ticket>>;
        /** @brief MUX 根绑定的快照类型。 */
        using MuxList = std::vector<std::shared_ptr<Prism::Mux::RootBind>>;

        /** @brief 在排空作用域退出时释放排空中的标志。 */
        struct DrainGuard final
        {
            /** @brief 借用的排空进行中标志。 */
            std::atomic<bool>& State;

            /** @brief 在离开排空作用域时释放标志。 */
            ~DrainGuard() noexcept
            {
                State.store(false, std::memory_order_release);
            }
        };

        /**
         * @brief 原子发布新增票据并移除已退休票据。
         * @param TicketValue 要登记的共享票据。
         */
        auto Append(const std::shared_ptr<Ticket>& TicketValue)
            -> void
        {
            for (;;)
            {
                auto Current = Tickets_.load(std::memory_order_acquire);
                auto Next = std::make_shared<TicketList>();
                Next->reserve(Current->size() + 1U);
                for (const auto& Existing : *Current)
                {
                    if (Existing->IsRetired())
                    {
                        const auto Failure = Existing->DrainFailure();
                        if (Failure.Failed() && !IsRetryableAttemptFailure(Failure))
                            (void)DrainFailure_.TrySet(Failure);
                    }
                    else
                        Next->push_back(Existing);
                }
                Next->push_back(TicketValue);
                if (Tickets_.compare_exchange_weak(Current, std::const_pointer_cast<const TicketList>(Next),
                        std::memory_order_acq_rel, std::memory_order_acquire))
                {
                    return;
                }
            }
        }

        /**
         * @brief 检查准入、路由、票据和 MUX 根是否均已退休。
         * @return 全部退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsPhysicallyRetired() const noexcept
            -> bool
        {
            if (!Admissions_->IsRetired() || !RouteBindings_->IsRetired())
            {
                return false;
            }
            for (const auto& TicketValue : *Tickets_.load(std::memory_order_acquire))
            {
                if (!TicketValue->IsRetired())
                {
                    return false;
                }
            }
            for (const auto& Mux : *Muxes_.load(std::memory_order_acquire))
            {
                if (!Mux->IsRetired())
                {
                    return false;
                }
            }
            return true;
        }

        /**
         * @brief 判断单轮失败是否可重试。
         * @param Failure 待检查的结果。
         * @return 失败为 Canceled 或 WouldBlock 时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsRetryableAttemptFailure(const Prism::Fault::Failure Failure) noexcept
            -> bool
        {
            return Failure.Failed() &&
                (Failure.Code == Prism::Fault::Code::Canceled ||
                    Failure.Code == Prism::Fault::Code::WouldBlock);
        }

        /**
         * @brief 在首因为空或可重试时保存次级失败。
         * @param[in,out] Primary 当前首因。
         * @param Secondary 待合并的结果。
         */
        static auto PreserveAttemptFailure(ProviderRetirementResult& Primary,
            const ProviderRetirementResult& Secondary) noexcept
            -> void
        {
            if (Secondary)
                return;
            if (Primary || IsRetryableAttemptFailure(Primary.error()))
            {
                Primary = std::unexpected(Secondary.error());
            }
        }

        /**
         * @brief 合并不可重试的次级失败。
         * @param[in,out] Primary 当前持久首因。
         * @param Secondary 待检查的结果。
         */
        static auto PreservePersistentFailure(ProviderRetirementResult& Primary,
            const ProviderRetirementResult& Secondary) noexcept
            -> void
        {
            if (!Secondary && !IsRetryableAttemptFailure(Secondary.error()))
            {
                PreserveAttemptFailure(Primary, Secondary);
            }
        }

        /**
         * @brief 先排空接入准入，再排空已登记的路由绑定。
         * @param[in,out] First 本轮首因，须保持有效至等待结束。
         * @param[in,out] Persistent 持久首因，须保持有效至等待结束。
         * @return 等待两类排空尝试结束，结果写入参数。
         */
        auto DrainAdmissionsAndRoutes(ProviderRetirementResult& First, ProviderRetirementResult& Persistent)
            -> Net::awaitable<void>
        {
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            const auto Admissions = co_await Admissions_->Drain();
            PreserveAttemptFailure(First, Admissions);
            PreservePersistentFailure(Persistent, Admissions);
            const auto Routes = co_await RouteBindings_->Drain();
            PreserveAttemptFailure(First, Routes);
            PreservePersistentFailure(Persistent, Routes);
        }

        /** @brief 当前绑定材料的原子共享句柄。 */
        std::atomic<std::shared_ptr<const BindingMaterial>> Material_;
        /** @brief 绑定所属代次的保活引用。 */
        Prism::Foundation::GenerationPin Generation_;
        /** @brief 代次使用状态的原子共享句柄。 */
        std::atomic<std::shared_ptr<Prism::Foundation::GenerationUseState>> UseState_;
        /** @brief 接入预约的准入与排空状态。 */
        std::shared_ptr<ProtocolAction> Admissions_;
        /** @brief 路由绑定预约的准入与排空状态。 */
        std::shared_ptr<ProtocolAction> RouteBindings_;
        /** @brief 持久排空失败的首因。 */
        Prism::Fault::FailState DrainFailure_;
        /** @brief 会话退休票据的原子快照。 */
        std::atomic<std::shared_ptr<const TicketList>> Tickets_{std::make_shared<const TicketList>()};
        /** @brief MUX 根绑定的原子快照。 */
        std::atomic<std::shared_ptr<const MuxList>> Muxes_{std::make_shared<const MuxList>()};
        /** @brief 是否已开始关闭流程。 */
        std::atomic<bool> Closed_{false};
        /** @brief 是否已有排空操作在执行。 */
        std::atomic<bool> Draining_{false};
    };

} // namespace Prism::Protocols

#include <Prism/Protocols/Common/Provider/Lifecycle/Admission.hpp>
#include <Prism/Protocols/Common/Provider/Lifecycle/Drain.hpp>
