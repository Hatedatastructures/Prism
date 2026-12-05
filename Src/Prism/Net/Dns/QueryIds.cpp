/** @file QueryIds.cpp @brief DNS 在途 ID 预约与无分配归还实现。 */
#include <Prism/Net/Dns/Detail/QueryIds.hpp>

#include <Prism/Foundation/Exception/Deviant.hpp>
#include <Prism/Foundation/Utility/Crypto/Random.hpp>

#include <array>
#include <atomic>
#include <string_view>
#include <utility>

namespace Prism::Network::Dns::Detail
{
    /** @brief 表示 DNS 在途查询标识容量配置无效。 */
    class QueryIdConfigurationError final : public Exception::Deviant
    {
    public:
        /** @brief 创建 DNS 活动 ID 上限无效的配置错误。 */
        QueryIdConfigurationError()
            : Exception::Deviant(Fault::MakeErrorCode(Fault::Code::ConfigErr),
                                 "DNS 在途 ID 上限必须在 1 到 65536 之间")
        {
        }

    protected:
        /**
         * @brief 获取配置错误的模块名。
         * @return 指向静态 DNS 名称的视图。
         */
        [[nodiscard]] auto TypeName() const noexcept
            -> std::string_view override
        {
            return "DNS";
        }
    };

    /** @brief 维护在途 DNS 标识位图、活动计数及容量上限。 */
    struct QueryIdState final
    {
        static_assert(std::atomic<std::uint64_t>::is_always_lock_free);

        /**
         * @brief 创建固定 ID 位图及活动额度上限。
         * @param LimitValue 上限，须在 1 到 65536 之间。
         * @throws QueryIdConfigurationError 上限无效时抛出。
         */
        explicit QueryIdState(const std::size_t LimitValue) : Limit(LimitValue)
        {
            if (Limit == 0 || Limit > 65536)
            {
                throw QueryIdConfigurationError();
            }
        }

        /**
         * @brief 尝试取得一个活动额度。
         * @return 取得额度时返回 true；已满或四次原子竞争均失败时返回 false。
         */
        [[nodiscard]] auto Enter() noexcept
            -> bool
        {
            auto Count = Active.load(std::memory_order_relaxed);
            for (std::size_t Attempt = 0; Attempt < 4 && Count < Limit; ++Attempt)
            {
                if (Active.compare_exchange_strong(Count, Count + 1, std::memory_order_acquire,
                                                   std::memory_order_relaxed))
                {
                    return true;
                }
            }
            return false;
        }

        /**
         * @brief 清除 ID 占用位并归还活动额度。
         * @param Id 此状态中已被预约的 ID。
         * @note 调用方须保证该 ID 和额度尚未归还。
         */
        auto Release(const std::uint16_t Id) noexcept
            -> void
        {
            Words[Id / 64].fetch_and(~(std::uint64_t{1} << (Id % 64)), std::memory_order_release);
            Active.fetch_sub(1, std::memory_order_release);
        }

        /** @brief 覆盖 65536 个 ID 的原子占用位图。 */
        std::array<std::atomic<std::uint64_t>, 1024> Words{};
        /** @brief 已取得的活动额度数，包括正在选择 ID 的调用。 */
        std::atomic<std::size_t> Active{0};
        /** @brief 同时允许的活动额度上限。 */
        const std::size_t Limit;
    };

    /** @brief 临时持有已取得的活动额度；未移交给 ID 预约时在析构归还。 */
    class QuerySlot final
    {
    public:
        /**
         * @brief 接收用于申请活动额度的共享状态。
         * @param StateValue 非空的 ID 状态。
         */
        explicit QuerySlot(std::shared_ptr<QueryIdState> StateValue) noexcept : State_(std::move(StateValue))
        {
        }

        /** @brief 未移交已取得的额度时归还该额度。 */
        ~QuerySlot() noexcept
        {
            if (Entered_)
            {
                State_->Active.fetch_sub(1, std::memory_order_release);
            }
        }

        /**
         * @brief 禁止复制临时活动额度 owner。
         * @param 1 被禁止复制的对象。
         */
        QuerySlot(const QuerySlot&) = delete;

        /**
         * @brief 禁止复制赋值临时活动额度 owner。
         * @param 1 被禁止复制的对象。
         * @return 此操作已禁用。
         */
        auto operator=(const QuerySlot&)
            -> QuerySlot& = delete;

        /**
         * @brief 从共享状态取得活动额度。
         * @return 取得额度时返回 true，否则返回 false。
         * @note 每个临时 owner 只应调用一次。
         */
        [[nodiscard]] auto Enter() noexcept
            -> bool
        {
            Entered_ = State_->Enter();
            return Entered_;
        }

        /** @brief 将已取得额度的归还责任交给 ID 预约。 */
        auto Transfer() noexcept
            -> void
        {
            Entered_ = false;
        }

    private:
        /** @brief 保活活动额度所属的 ID 状态。 */
        std::shared_ptr<QueryIdState> State_;
        /** @brief 是否仍由本对象负责归还活动额度。 */
        bool Entered_{false};
    };
}

namespace Prism::Network::Dns
{
    QueryIdReservation::QueryIdReservation(std::shared_ptr<Detail::QueryIdState> State,
                                           const std::uint16_t Id) noexcept
        : State_(std::move(State)), Id_(Id)
    {
    }

    QueryIdReservation::~QueryIdReservation() noexcept
    {
        Release();
    }

    QueryIdReservation::QueryIdReservation(QueryIdReservation&& Other) noexcept
        : State_(std::move(Other.State_)), Id_(std::exchange(Other.Id_, 0))
    {
    }

    auto QueryIdReservation::operator=(QueryIdReservation&& Other) noexcept
        -> QueryIdReservation&
    {
        if (this != &Other)
        {
            Release();
            State_ = std::move(Other.State_);
            Id_ = std::exchange(Other.Id_, 0);
        }
        return *this;
    }

    auto QueryIdReservation::Id() const noexcept
        -> std::uint16_t
    {
        return Id_;
    }

    auto QueryIdReservation::Release() noexcept
        -> void
    {
        if (State_)
        {
            State_->Release(Id_);
            State_.reset();
        }
        Id_ = 0;
    }

    QueryIds::QueryIds(const std::size_t MaxActive)
        : State_(std::make_shared<Detail::QueryIdState>(MaxActive))
    {
    }

    auto QueryIds::TryAcquire()
        -> std::expected<QueryIdReservation, Fault::Failure>
    {
        Detail::QuerySlot Slot(State_);
        if (!Slot.Enter())
        {
            return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable, {}});
        }
        std::array<std::uint8_t, 32> Random{};
        const auto Filled = Crypto::FillRandom(Random);
        if (!Filled)
        {
            return std::unexpected(Filled.error());
        }
        for (std::size_t Index = 0; Index < Random.size(); Index += 2)
        {
            const auto Id = static_cast<std::uint16_t>((Random[Index] << 8) | Random[Index + 1]);
            const auto Mask = std::uint64_t{1} << (Id % 64);
            const auto Before = State_->Words[Id / 64].fetch_or(Mask, std::memory_order_acq_rel);
            if ((Before & Mask) == 0)
            {
                auto Reservation = QueryIdReservation(State_, Id);
                Slot.Transfer();
                return Reservation;
            }
        }
        return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable, {}});
    }

    auto QueryIds::Active() const noexcept
        -> std::size_t
    {
        return State_->Active.load(std::memory_order_acquire);
    }
} // namespace Prism::Network::Dns
