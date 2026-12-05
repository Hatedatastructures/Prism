/** @file BoundCat.cpp @brief 已发布 provider binding catalog 的关闭与排空实现。 */
#include <Prism/Composition/Provider/BoundCat.hpp>
#include <Prism/Composition/Detail/BoundClose.hpp>

#include <algorithm>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace Prism::Composition::Provider
{
    namespace
    {
        /**
         * @brief 判断本轮排空错误是否可以重试。
         * @param Failure 待检查的错误。
         * @return 错误为 Canceled 或 WouldBlock 时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetryableDrainAttempt(const Prism::Fault::Failure Failure) noexcept
            -> bool
        {
            return Failure.Failed() &&
                (Failure.Code == Prism::Fault::Code::Canceled ||
                 Failure.Code == Prism::Fault::Code::WouldBlock);
        }

        /**
         * @brief 判断排空错误是否应作为持久首因保存。
         * @param Failure 待检查的错误。
         * @param HasDurableFailureSource owner 是否提供持久错误来源。
         * @return 非失败状态、Canceled 和 WouldBlock 返回 false；Blocked 仅在无持久来源时为 true，
         *         其余错误返回 true。
         */
        [[nodiscard]] auto IsPersistentDrainFailure(const Prism::Fault::Failure Failure,
                                                    const bool HasDurableFailureSource) noexcept
            -> bool
        {
            return Failure.Failed() && Failure.Code != Prism::Fault::Code::Canceled &&
                Failure.Code != Prism::Fault::Code::WouldBlock &&
                (Failure.Code != Prism::Fault::Code::Blocked || !HasDurableFailureSource);
        }

        /**
         * @brief 在尚无首因时保存符合条件的持久错误。
         * @param[in,out] First 已保存的首因。
         * @param Cause 本次观察到的错误。
         * @param HasDurableFailureSource owner 是否提供持久错误来源。
         */
        auto PreserveFirstFailure(std::optional<Prism::Fault::Failure>& First,
                                  const Prism::Fault::Failure Cause,
                                  const bool HasDurableFailureSource) noexcept
            -> void
        {
            if (!First && IsPersistentDrainFailure(Cause, HasDurableFailureSource))
            {
                First = Cause;
            }
        }

        /** @brief 一次 owner 排空尝试及其独立退休观察。 */
        struct DrainAttemptReceipt final
        {
            /** @brief 本轮排空返回的结果。 */
            std::expected<void, Prism::Fault::Failure> Result;
            /** @brief owner 已记录的持久错误。 */
            std::optional<Prism::Fault::Failure> RecordedFailure;
            /** @brief 本轮观察到的物理退休状态。 */
            PhysicalRetirementState Retirement{PhysicalRetirementState::Unknown};
            /** @brief owner 是否提供持久错误来源。 */
            bool HasDurableFailureSource{false};
        };

        /**
         * @brief 根据排空结果和退休状态保存首因或本轮可重试错误。
         * @param Attempt 单个 owner 的排空回执。
         * @param[in,out] FirstFailure 持久首因及退休后保留的本轮错误。
         * @param[in,out] RetryableFailure 本轮尚未退休时的可重试错误。
         */
        auto ObserveDrainAttempt(const DrainAttemptReceipt& Attempt,
                                 std::optional<Prism::Fault::Failure>& FirstFailure,
                                 std::optional<Prism::Fault::Failure>& RetryableFailure) noexcept
            -> void
        {
            if (Attempt.RecordedFailure)
            {
                PreserveFirstFailure(FirstFailure, *Attempt.RecordedFailure, true);
            }
            if (!Attempt.Result)
            {
                const auto Cause = Attempt.Result.error();
                if (IsRetryableDrainAttempt(Cause))
                {
                    if (Attempt.Retirement == PhysicalRetirementState::Retired)
                    {
                        if (!FirstFailure)
                        {
                            FirstFailure = Cause;
                        }
                    }
                    else if (!RetryableFailure)
                    {
                        RetryableFailure = Cause;
                    }
                }
                else
                {
                    PreserveFirstFailure(FirstFailure, Cause, Attempt.HasDurableFailureSource);
                }
            }
            if (Attempt.Retirement != PhysicalRetirementState::Retired && !RetryableFailure)
            {
                RetryableFailure = Prism::Fault::Failure{Prism::Fault::Code::Blocked};
            }
        }

        /**
         * @brief 从可选错误中筛选持久首因。
         * @param Failure 待检查的可选错误。
         * @return 符合持久错误条件时返回该错误，否则返回空值。
         */
        [[nodiscard]] auto DurableFailureOf(const std::optional<Prism::Fault::Failure>& Failure) noexcept
            -> std::optional<Prism::Fault::Failure>
        {
            if (Failure && IsPersistentDrainFailure(*Failure, true))
            {
                return Failure;
            }
            return {};
        }

        /**
         * @brief 读取具体 owner 提供的持久排空错误。
         * @tparam T 具体 owner 类型。
         * @param Value 同步借用的共享 owner 句柄。
         * @return owner 非空且报告持久错误时返回错误，否则返回空值。
         */
        template <typename T>
        [[nodiscard]] auto OwnerDrainFailure(const std::shared_ptr<T>& Value) noexcept
            -> std::optional<Prism::Fault::Failure>
        {
            if constexpr (requires { Value->DrainFailure(); })
            {
                if (!Value)
                {
                    return {};
                }
                const auto Failure = Value->DrainFailure();
                if (IsPersistentDrainFailure(Failure, true))
                {
                    return Failure;
                }
            }
            return {};
        }

        /**
         * @brief 查询具体 owner 的物理退休状态。
         * @tparam T 具体 owner 类型。
         * @param Value 同步借用的共享 owner 句柄。
         * @return 空句柄或已退休返回 Retired，未退休返回 Active，无法查询返回 Unknown。
         */
        template <typename T>
        auto OwnerPhysicalRetirement(const std::shared_ptr<T>& Value) noexcept
            -> PhysicalRetirementState
        {
            if (!Value)
            {
                return PhysicalRetirementState::Retired;
            }
            if constexpr (requires { Value->IsRetired(); })
            {
                if (Value->IsRetired())
                {
                    return PhysicalRetirementState::Retired;
                }
                return PhysicalRetirementState::Active;
            }
            return PhysicalRetirementState::Unknown;
        }

        /**
         * @brief 从支持的协议 owner 派生带多路复用的流工厂。
         * @tparam T 具体 owner 类型。
         * @param Owner 同步借用的协议 owner 句柄。
         * @param Mux 同步借用的多路复用根句柄。
         * @return 支持且派生成功时返回共享工厂，否则返回空指针。
         */
        template <typename T>
        auto MuxStreamOf(const std::shared_ptr<T>& Owner, const std::shared_ptr<Prism::Mux::RootBind>& Mux)
            -> std::shared_ptr<Prism::Contract::StrmFact>
        {
            if (!Owner)
            {
                return {};
            }
            if constexpr (std::is_same_v<T, Prism::Socks5::Binding>)
            {
                return Owner->WithAdmission(
                    Prism::Socks5::Binding::AdmissionPolicy{.Mux = Mux, .UdpEnabled = std::nullopt});
            }
            else if constexpr (std::is_same_v<T, Prism::Shadowsocks2022::Binding>)
            {
                return Owner->WithMux(Mux);
            }
            return {};
        }

        /**
         * @brief 等待具体 owner 的一次排空尝试。
         * @tparam T owner 句柄类型。
         * @param Owner 借用的句柄，须保持有效且不变至协程结束。
         * @return 等待结束后返回 owner 的结果；空句柄或不支持排空时返回成功。
         */
        template <typename T>
        auto DrainOwner(const T& Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (!Owner)
            {
                co_return std::expected<void, Prism::Fault::Failure>{};
            }
            if constexpr (requires { Owner->Drain(); })
            {
                co_return co_await Owner->Drain();
            }
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 清空协议绑定变体中的共享 owner 句柄。
         * @param[in,out] Owner 要清空的绑定变体。
         */
        auto ReleaseOwner(ActiveBinding& Owner) noexcept
            -> void
        {
            std::visit(
                [](auto& Value)
                {
                    Value.reset();
                },
                Owner);
        }
    } // namespace

    auto PhysicalRetirementReceipt::Complete() const noexcept
        -> bool
    {
        for (const auto& Owner : Owners)
        {
            if (Owner.State != PhysicalRetirementState::Retired)
            {
                return false;
            }
        }
        return true;
    }

    auto BoundInstance::PhysicalRetirement() const noexcept
        -> PhysicalRetirementState
    {
        return std::visit(
            [](const auto& Value)
            {
                return OwnerPhysicalRetirement(Value);
            },
            Owner);
    }

    auto BoundInstance::DrainFailure() const noexcept
        -> std::optional<Prism::Fault::Failure>
    {
        return std::visit(
            [](const auto& Value)
            {
                return OwnerDrainFailure(Value);
            },
            Owner);
    }

    auto BoundInstance::HasDrainFailureSource() const noexcept
        -> bool
    {
        return std::visit(
            [](const auto& Value)
            {
                return requires { Value->DrainFailure(); };
            },
            Owner);
    }

    auto BoundInstance::Stream() const
        -> std::shared_ptr<Prism::Contract::StrmFact>
    {
        return std::visit(
            [](const auto& Value) -> std::shared_ptr<Prism::Contract::StrmFact>
            {
                using T = typename std::decay_t<decltype(Value)>::element_type;
                if constexpr (std::is_base_of_v<Prism::Contract::StrmFact, std::remove_const_t<T>>)
                {
                    return Value;
                }
                return {};
            },
            Owner);
    }

    auto BoundInstance::MuxStream(std::shared_ptr<Prism::Mux::RootBind> Mux) const
        -> std::shared_ptr<Prism::Contract::StrmFact>
    {
        return std::visit(
            [&Mux](const auto& Value)
            {
                return MuxStreamOf(Value, Mux);
            },
            Owner);
    }

    auto BoundInstance::Quic() const
        -> std::shared_ptr<Prism::Contract::QuicConnectionFactory>
    {
        return std::visit(
            [](const auto& Value) -> std::shared_ptr<Prism::Contract::QuicConnectionFactory>
            {
                using T = typename std::decay_t<decltype(Value)>::element_type;
                if constexpr (std::is_base_of_v<Prism::Contract::QuicConnectionFactory,
                                                std::remove_const_t<T>>)
                {
                    return Value;
                }
                return {};
            },
            Owner);
    }

    auto BoundInstance::Raw() const
        -> std::shared_ptr<Prism::Contract::RawDatagramIngress>
    {
        if (const auto* Value = std::get_if<std::shared_ptr<Prism::Shadowsocks2022::Binding>>(&Owner))
        {
            if (*Value)
            {
                return (*Value)->RawIngress();
            }
        }
        return {};
    }

    BoundCat::BoundCat(BoundCat&& Other) noexcept
        : Entries_(std::move(Other.Entries_)), Muxes_(std::move(Other.Muxes_)),
          CarrierOwners_(std::move(Other.CarrierOwners_)), UseState_(std::move(Other.UseState_)),
          FirstFailure_(std::move(Other.FirstFailure_))
    {
        Other.FirstFailure_.reset();
    }

    auto BoundCat::operator=(BoundCat&& Other) noexcept
        -> BoundCat&
    {
        if (this != &Other)
        {
            Close();
            Entries_ = std::move(Other.Entries_);
            Muxes_ = std::move(Other.Muxes_);
            CarrierOwners_ = std::move(Other.CarrierOwners_);
            UseState_ = std::move(Other.UseState_);
            if (!FirstFailure_)
            {
                FirstFailure_ = std::move(Other.FirstFailure_);
            }
            Other.FirstFailure_.reset();
        }
        return *this;
    }

    BoundCat::~BoundCat()
    {
        Close();
    }

    BoundCat::BoundCat(std::vector<BoundInstance> Values, std::vector<BoundMux> Muxes,
                               std::shared_ptr<Prism::Foundation::GenerationUseState> UseState)
        : Entries_(std::move(Values)), Muxes_(std::move(Muxes)), UseState_(std::move(UseState))
    {
    }

    auto BoundCat::QuicIngressBinding() const
        -> std::expected<std::optional<Prism::Contract::QuicIngressBindingSnapshot::Binding>,
                         Prism::Contract::ProvFail>
    {
        auto Result = std::optional<Prism::Contract::QuicIngressBindingSnapshot::Binding>{};
        for (const auto& Entry : Entries_)
        {
            auto Factory = Entry.Quic();
            if (!Factory)
            {
                continue;
            }
            if (Result)
            {
                return std::unexpected(Prism::Contract::ProvFail{
                    Prism::Contract::ProviderError::AmbiguousListener, Entry.Id, "Quic.Listener"});
            }
            Result.emplace(
                Prism::Contract::QuicIngressBindingSnapshot::Binding{Entry.Id, std::move(Factory)});
        }
        return Result;
    }

    auto BoundCat::Find(const std::string_view Id) const
        -> const BoundInstance*
    {
        for (const auto& Value : Entries_)
        {
            if (Value.Id == Id)
            {
                return &Value;
            }
        }
        return nullptr;
    }

    auto BoundCat::AdoptCarrierOwner(std::string Name,
                                         std::shared_ptr<Prism::Contract::CarrCatOwn> Owner)
        -> std::expected<void, Prism::Contract::ProvFail>
    {
        if (Name.empty() || !Owner)
        {
            return std::unexpected(Prism::Contract::ProvFail{
                Prism::Contract::ProviderError::InvalidConfiguration, std::move(Name), "Carriers.Owner"});
        }
        const auto Duplicate = std::find_if(
            CarrierOwners_.begin(), CarrierOwners_.end(),
            [&Name](const auto& Entry)
            {
                return Entry.first == Name;
            });
        if (Duplicate != CarrierOwners_.end())
        {
            return std::unexpected(Prism::Contract::ProvFail{
                Prism::Contract::ProviderError::AlreadyBound, std::move(Name), "Carriers.Owner"});
        }
        CarrierOwners_.emplace_back(std::move(Name), std::move(Owner));
        return {};
    }

    auto BoundCat::MuxesForProtocol(const std::string_view ProtocolId) const
        -> std::vector<BoundMux>
    {
        return Prism::Composition::Provider::MuxesForProtocol(ProtocolId, Muxes_);
    }

    auto BoundCat::PhysicalRetirement() const
        -> PhysicalRetirementReceipt
    {
        PhysicalRetirementReceipt Receipt;
        Receipt.Owners.reserve(Entries_.size() + Muxes_.size() + CarrierOwners_.size());
        for (const auto& Entry : Entries_)
        {
            Receipt.Owners.push_back({Entry.Id, Entry.PhysicalRetirement()});
        }
        for (const auto& Mux : Muxes_)
        {
            Receipt.Owners.push_back({"Mux." + Mux.Id, Mux.PhysicalRetirement()});
        }
        for (const auto& [Name, Owner] : CarrierOwners_)
        {
            auto State = PhysicalRetirementState::Retired;
            if (Owner)
            {
                if (!Owner->IsRetired())
                {
                    State = PhysicalRetirementState::Active;
                }
            }
            Receipt.Owners.push_back({"TlsCarrier." + Name, State});
        }
        return Receipt;
    }

    auto BoundCat::Close() noexcept
        -> void
    {
        // 先正常关闭 Mux root，避免协议 factory 转发 Close 时将同一 root 升级为显式取消。
        for (const auto& Mux : Muxes_)
        {
            Mux.Close();
        }
        for (auto& Entry : Entries_)
        {
            std::visit(
                [](const auto& Owner)
                {
                    CloseOwner(Owner);
                },
                Entry.Owner);
        }
        for (const auto& [Name, Owner] : CarrierOwners_)
        {
            (void)Name;
            if (Owner)
            {
                Owner->Close();
            }
        }
    }

    auto BoundCat::Drain()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        Close();
        auto RetryableAttemptFailure = std::optional<Prism::Fault::Failure>{};
        for (auto& Entry : Entries_)
        {
            const auto Result = co_await std::visit(
                [](const auto& Owner)
                {
                    return DrainOwner(Owner);
                },
                Entry.Owner);
            const auto Retirement = Entry.PhysicalRetirement();
            ObserveDrainAttempt(
                {Result, DurableFailureOf(Entry.DrainFailure()), Retirement, Entry.HasDrainFailureSource()},
                FirstFailure_, RetryableAttemptFailure);
        }
        for (auto& Mux : Muxes_)
        {
            const auto Result = co_await Mux.Drain();
            const auto Retirement = Mux.PhysicalRetirement();
            ObserveDrainAttempt({Result, DurableFailureOf(Mux.DrainFailure()), Retirement, true},
                                FirstFailure_, RetryableAttemptFailure);
        }
        for (auto& [Name, Owner] : CarrierOwners_)
        {
            if (!Owner)
            {
                continue;
            }
            const auto Result = co_await Owner->Drain();
            const bool Retired = Owner->IsRetired();
            auto Retirement = PhysicalRetirementState::Active;
            if (Retired)
            {
                Retirement = PhysicalRetirementState::Retired;
            }
            ObserveDrainAttempt({Result, {}, Retirement, false}, FirstFailure_, RetryableAttemptFailure);
            if (Retired)
            {
                Owner.reset();
            }
            (void)Name;
        }
        const bool PhysicallyRetired = PhysicalRetirement().Complete();
        for (const auto& Entry : Entries_)
        {
            if (const auto Durable = DurableFailureOf(Entry.DrainFailure()))
            {
                PreserveFirstFailure(FirstFailure_, *Durable, true);
            }
        }
        for (const auto& Mux : Muxes_)
        {
            if (const auto Durable = DurableFailureOf(Mux.DrainFailure()))
            {
                PreserveFirstFailure(FirstFailure_, *Durable, true);
            }
        }
        for (auto& Entry : Entries_)
        {
            if (Entry.PhysicalRetirement() == PhysicalRetirementState::Retired)
            {
                ReleaseOwner(Entry.Owner);
            }
        }
        if (FirstFailure_)
        {
            co_return std::unexpected(*FirstFailure_);
        }
        if (!PhysicallyRetired)
        {
            co_return std::unexpected(
                RetryableAttemptFailure.value_or(Prism::Fault::Failure{Prism::Fault::Code::Blocked}));
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }
} // namespace Prism::Composition::Provider
