/** @file Binding.hpp @brief AnyTLS 的冷密码 wire 配置与 ingress 服务绑定。 */
#pragma once
#include <Prism/Account/Credential.hpp>
#include <Prism/Contract/Ingress/ProvFail.hpp>
#include <Prism/Contract/Services/AuthSvcs.hpp>
#include <Prism/Contract/Services/Stream.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Anytls/Ingress.hpp>

#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Anytls
{
    /**
     * @brief 复制 AnyTLS 密码并封装为账户凭据。
     * @param Value 非空密码文本，调用期间保持有效。
     * @return 持有密码副本的凭据。
     * @throws std::invalid_argument 密码为空时抛出。
     */
    [[nodiscard]] auto PrepareAccountCredential(std::string_view Value)
        -> Prism::Account::Credential;

    /** @brief 已准备的实例标识和入站配置。 */
    struct PreparedBinding final
    {
        /** @brief 提供给上层装配的实例标识。 */
        std::string Instance;
        /** @brief 供绑定接管的入站配置与服务。 */
        IngressOptions Options;
    };

    /**
     * @brief AnyTLS 冷配置与候选投影的 provider owner。
     * @details 排空只覆盖冷配置和投影租约。
     */
    class Binding final
    {
        /** @brief 共享保存投影门控、排空状态和冷配置。 */
        struct State final
        {
            /**
             * @brief 接收入站配置。
             * @param Value 按值移交的配置与服务。
             */
            explicit State(IngressOptions Value) : Options(std::move(Value))
            {
            }

            /** @brief 投影计数与封止位。 */
            std::atomic<std::uint64_t> ProjectionGate{0U};
            /** @brief 是否已有排空尝试在执行。 */
            std::atomic<bool> DrainInProgress{false};
            /** @brief 冷配置是否已释放。 */
            std::atomic<bool> Retired{false};
            /** @brief 尚未退休的冷配置。 */
            std::optional<IngressOptions> Options;
        };

    public:
        /**
         * @brief 构造持有配置材料的 AnyTLS provider owner。
         * @param Value 按值移交的配置与服务。
         */
        explicit Binding(IngressOptions Value);

        /**
         * @brief 禁止复制绑定。
         * @param 1 不可复制的绑定。
         */
        Binding(const Binding&) = delete;

        /**
         * @brief 禁止复制赋值绑定。
         * @param 1 不可复制的绑定。
         * @return 此操作已禁用，不会返回。
         */
        auto operator=(const Binding&)
            -> Binding& = delete;

        /** @brief 封止新的候选投影；已取得的投影租约仍可完成当前同步构造。 */
        auto Close() const noexcept
            -> void;

        /** @brief 保活一次同步候选构造，直至派生 ingress owner 已建立。 */
        class Projection final
        {
        public:
            /**
             * @brief 禁止复制投影租约。
             * @param 1 不可复制的租约。
             */
            Projection(const Projection&) = delete;

            /**
             * @brief 禁止复制赋值投影租约。
             * @param 1 不可复制的租约。
             * @return 此操作已禁用，不会返回。
             */
            auto operator=(const Projection&)
                -> Projection& = delete;

            /**
             * @brief 移交投影租约。
             * @param Other 移交租约的对象。
             */
            Projection(Projection&& Other) noexcept;

            /**
             * @brief 非自赋值时释放当前租约并接收另一个租约。
             * @param Other 移交租约的对象。
             * @return 当前投影对象。
             */
            auto operator=(Projection&& Other) noexcept
                -> Projection&;

            /** @brief 归还当前投影租约。 */
            ~Projection();

            /**
             * @brief 借用投影保活的入站配置。
             * @return 配置引用；投影有效且未移动或释放期间有效。
             * @note 不得对移出后的投影调用。
             */
            [[nodiscard]] auto Options() const noexcept
                -> const IngressOptions&
            {
                return *State_->Options;
            }

        private:
            friend class Binding;

            /**
             * @brief 接管已经登记的投影状态。
             * @param Value 共享持有的绑定状态。
             */
            explicit Projection(std::shared_ptr<State> Value) noexcept
                : State_(std::move(Value))
            {
            }

            /** @brief 归还已登记的投影；重复调用无效。 */
            auto Release() noexcept
                -> void;

            /** @brief 本租约保活的绑定状态。 */
            std::shared_ptr<State> State_;
        };

        /**
         * @brief 为同步候选构造取得投影租约。
         * @return 成功返回租约；已封止或投影计数达到上限时返回空值。
         * @note 租约存活期间 Drain 返回 Blocked 并保留配置。
         */
        [[nodiscard]] auto BeginProjection() const noexcept
            -> std::optional<Projection>;

        /**
         * @brief 封止投影并尝试释放本 provider 的冷配置。
         * @return 等待本次尝试结束；已退休时成功，投影仍活动返回 Blocked，排空进行中返回 WouldBlock。
         * @note 调用方须保活本绑定至协程结束；此回执不代表派生会话已退休。
         */
        [[nodiscard]] auto Drain() const
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询冷配置与投影租约是否已退休。
         * @return 已封止、无活动投影且冷配置已释放时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

        /**
         * @brief 查询持久排空错误。
         * @return 始终返回空错误；活动投影导致的 Blocked 只属于本轮尝试。
         */
        [[nodiscard]] auto DrainFailure() const noexcept
            -> Prism::Fault::Failure
        {
            return {};
        }

    private:
        /** @brief 投影门控中的封止位。 */
        static constexpr std::uint64_t ClosedBit = std::uint64_t{1} << 63U;
        /** @brief 投影门控中的活动计数掩码。 */
        static constexpr std::uint64_t ProjectionMask = ClosedBit - 1U;
        /** @brief 由绑定和投影共享的冷配置状态。 */
        std::shared_ptr<State> State_;
    };

    /**
     * @brief 校验认证与流服务并准备 AnyTLS 入站选项。
     * @param Instance 按值移交的实例标识。
     * @param Authentication 按值接收的认证服务，须包含代次、认证器和密码凭据。
     * @param Streams 按值移交的流服务，须包含出站服务。
     * @return 成功返回准备结果；认证、出站或密码凭据无效时返回相应错误。
     * @note 按遍历顺序选择首个非空密码；遍历失败时返回 InvalidCredential。
     */
    [[nodiscard]] auto PrepareProviderBinding(
        std::string Instance,
        Prism::Contract::AuthSvcs Authentication,
        Prism::Contract::StreamServices Streams)
        -> std::expected<PreparedBinding, Prism::Contract::ProvFail>;

    /**
     * @brief 以已准备选项建立 provider binding owner。
     * @param Prepared 按值移交的准备结果，仅 Options 交给绑定。
     * @return 新绑定的共享所有权。
     */
    [[nodiscard]] auto BindProvider(PreparedBinding Prepared)
        -> std::shared_ptr<const Binding>;
}
