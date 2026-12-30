/**
 * @file TlsOwner.hpp
 * @brief TCP TLS callbacks 的 generation owner 与真实退休回执。
 */
#pragma once

#include <Prism/Application/Composition/ProtocolCatalog.hpp>
#include <Prism/Application/Composition/Recognition/Registry.hpp>
#include <Prism/Contracts/Ingress/ProviderFailure.hpp>
#include <Prism/Contracts/Transport/Catalog.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Runtime/Recognition/Candidate/Candidate.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Composition::Provider
{
    namespace Net = boost::asio;
    namespace Recognition = Prism::Composition::Recognition;
    namespace Core = Prism::Recognition;

    /** @brief 候选注册表中的载体回调注册项。 */
    using TransportRegistration = Recognition::CandidateRegistry::TransportRegistration;
    /** @brief 载体接入回调交付的结果。 */
    using CarrierResult = Core::TransportAcceptResult;
    /** @brief 载体接入和排空使用的错误。 */
    using TransportFailure = Prism::Fault::Failure;
    /** @brief 活动计数归零时通知排空协程的通道。 */
    using CallbackSignal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

    /** @brief 持有一代载体接入回调；注册表中的包装只弱引用本目录。 */
    class TlsOwner final : public Prism::Contract::TransportCatalog,
                           public std::enable_shared_from_this<TlsOwner>
    {
    public:
        /** @brief 一个载体实例的注册标识和真实回调。 */
        struct Entry final
        {
            /** @brief 载体提供者的类型化槽位。 */
            Prism::Composition::Protocol::ProviderKey Key;
            /** @brief 载体实例标识；空值表示默认实例。 */
            std::string Id;
            /** @brief 目录持有的接入回调及其注册信息。 */
            TransportRegistration Registration;
        };

        /**
         * @brief 禁止复制载体回调目录。
         * @param 1 不可复制的目录。
         */
        TlsOwner(const TlsOwner&) = delete;

        /**
         * @brief 禁止复制赋值载体回调目录。
         * @param 1 不可复制的目录。
         * @return 此操作已禁用，不会返回。
         */
        auto operator=(const TlsOwner&) -> TlsOwner& = delete;

        /** @brief 析构时封止准入，不等待排空。 */
        ~TlsOwner() override;

        /**
         * @brief 把弱引用包装回调登记到尚未发布的注册表。
         * @param[in,out] Registry 接收注册项；失败时已登记的项不会回滚。
         * @return 全部登记成功时返回成功；重复调用或注册表拒绝时返回错误。
         * @details 开始登记后不能重试。
         */
        [[nodiscard]] auto Register(Recognition::CandidateRegistry& Registry)
            -> std::expected<void, Prism::Contract::ProviderFailure>;

        /** @brief 封止回调准入；不取消已计数的调用。 */
        auto Close() noexcept
            -> void override;

        /**
         * @brief 封止准入并等待活动计数归零，清空目录持有的回调。
         * @return 等待结束后交付结果；成功表示已发布退休状态，并发排空或信号接收失败返回错误。
         * @details 调用后至等待结束须保持对象存活；等待期间禁用取消。
         * @note 已取得的代次预约在退出活动计数前归还。
         * @note 封止或代次预约失败时的输入退休不计入活动数。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, TransportFailure>> override;

        /**
         * @brief 查询目录是否已发布退休状态。
         * @return 排空成功并发布退休状态时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override;

    private:
        friend class FrozenTlsCarrierCatalog;

        /** @brief 为一次已准入调用持有目录和代次活动预约。 */
        struct Invocation final
        {
            /** @brief 调用期间保活的目录。 */
            std::shared_ptr<TlsOwner> Owner;
            /** @brief 调用期间持有的代次活动预约。 */
            Prism::Foundation::GenerationUseLease Lease;

            /** @brief 先归还预约，再退出目录的活动计数。 */
            ~Invocation();
        };

        /** @brief 在排空尝试结束时释放排空标志。 */
        struct DrainGuard final
        {
            /** @brief 本次排空占用的标志。 */
            std::atomic_flag& Flag;

            /** @brief 清除排空标志。 */
            ~DrainGuard();
        };

        /**
         * @brief 接收已绑定回调及代次活动状态。
         * @param Values 要移入的回调注册项。
         * @param UseState 申请代次活动预约的共享状态。
         */
        explicit TlsOwner(std::vector<Entry> Values,
            std::shared_ptr<Prism::Foundation::GenerationUseState> UseState);

        /**
         * @brief 为指定回调生成弱引用包装。
         * @param Index 目录中有效条目的索引。
         * @return 引用本目录且不延长其寿命的注册项。
         */
        [[nodiscard]] auto MakeRegistration(const std::size_t Index)
            -> TransportRegistration;

        /**
         * @brief 尝试取得目录并调用回调，否则退休输入。
         * @tparam Input 接入请求类型。
         * @param Weak 指向目录的弱引用。
         * @param Index 目标回调在目录中的索引。
         * @param Request 要交给回调或退休的接入请求。
         * @return 等待调用或输入退休结束后交付接入结果。
         */
        template <typename Input>
        [[nodiscard]] static auto InvokeOrRetire(std::weak_ptr<TlsOwner> Weak, const std::size_t Index,
            Input Request)
            -> Net::awaitable<CarrierResult>;

        /**
         * @brief 预约活动和代次使用后调用目录中的回调。
         * @tparam Input 接入请求类型。
         * @param Index 目标回调在目录中的索引。
         * @param Request 要交给回调或退休的接入请求。
         * @return 等待回调或输入退休结束后交付接入结果。
         */
        template <typename Input>
        [[nodiscard]] auto Invoke(const std::size_t Index, Input Request)
            -> Net::awaitable<CarrierResult>;

        /**
         * @brief 尝试退休被拒绝请求的输入载体。
         * @tparam Input 接入请求类型。
         * @param Request 持有待退休输入的请求。
         * @param Cause 拒绝请求的原因。
         * @return 等待退休尝试结束后交付携带错误的接入结果。
         */
        template <typename Input>
        [[nodiscard]] static auto RejectInput(Input Request, TransportFailure Cause)
            -> Net::awaitable<CarrierResult>;

        /**
         * @brief 尝试预约一次目录活动。
         * @return 准入开放且计数未满时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Enter() noexcept
            -> bool;

        /** @brief 归还一次目录活动；封止后最后一项退出时通知排空等待者。 */
        auto Leave() noexcept
            -> void;

        /**
         * @brief 查询当前目录活动数。
         * @return 原子读取到的活动预约数。
         */
        [[nodiscard]] auto ActiveCount() const noexcept
            -> std::uint64_t;

        /** @brief 向当前排空等待者尝试发送通知。 */
        auto NotifyDrain() noexcept
            -> void;

        /**
         * @brief 清除与指定通道相同的排空等待者。
         * @param Signal 当前排空尝试安装的通知通道。
         */
        auto ClearWaiter(const std::shared_ptr<CallbackSignal>& Signal) noexcept
            -> void;

        /**
         * @brief 构造载体提供者错误。
         * @param Code 错误码。
         * @param Id 关联的实例标识。
         * @param Path 出错的配置或操作路径。
         * @return 持有标识和路径副本的错误。
         */
        [[nodiscard]] static auto ProviderFailure(const Prism::Contract::ProviderError Code,
            const std::string_view Id, const std::string_view Path)
            -> Prism::Contract::ProviderFailure;

        /** @brief 准入状态中的封止位。 */
        static constexpr std::uint64_t ClosedBit{std::uint64_t{1} << 63U};
        /** @brief 准入状态中的活动计数掩码。 */
        static constexpr std::uint64_t CountMask{ClosedBit - 1U};

        /** @brief 本目录持有的载体接入回调。 */
        std::vector<Entry> Entries_;
        /** @brief 用于申请代次活动预约的共享状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState_;

        /** @brief 原子保存封止位及目录活动计数。 */
        std::atomic<std::uint64_t> Gate_{0U};
        /** @brief 是否已清理目录回调并发布退休状态。 */
        std::atomic<bool> Retired_{false};
        /** @brief 是否已有排空尝试在途。 */
        std::atomic_flag Draining_ = ATOMIC_FLAG_INIT;
        /** @brief 当前排空尝试安装的通知通道。 */
        std::atomic<std::shared_ptr<CallbackSignal>> Waiter_{};
        /** @brief 是否已开始向注册表登记。 */
        bool Registered_{false};
    };
} // namespace Prism::Composition::Provider
