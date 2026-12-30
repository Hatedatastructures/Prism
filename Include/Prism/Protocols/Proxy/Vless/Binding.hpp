/**
 * @file Binding.hpp
 * @brief VLESS 冷 UUID、认证、generation 与接入退休 owner。
 */
#pragma once

#include <Prism/Account/Auth/Credential.hpp>
#include <Prism/Contracts/Ingress/ProviderFailure.hpp>
#include <Prism/Contracts/Packet/Service.hpp>
#include <Prism/Contracts/Services/Auth.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/Provider/Lifecycle/Owner.hpp>
#include <Prism/Protocols/Proxy/Vless/Vless.hpp>
#include <Prism/Protocols/Multiplex/RootBind.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace Prism::Vless
{
    class Ingress;

    /** @brief 创建 VLESS 入站工厂时使用的路由选项。 */
    struct IngressRoute final
    {
        /** @brief 可选的多路复用根绑定。 */
        std::shared_ptr<Prism::Mux::RootBind> Mux;
        /** @brief 是否允许路由处理 UDP。 */
        bool EnableUdp{true};
    };

    /**
     * @brief 将账户 UUID 文本解析为 16 字节。
     * @param Value 十六进制文本；连字符可出现在任意位置。
     * @return 恰有 32 个十六进制数字时返回字节值，否则返回空值。
     */
    [[nodiscard]] auto ParseAccountUuid(std::string_view Value)
        -> std::optional<std::array<std::uint8_t, 16>>;

    /**
     * @brief 将账户 UUID 文本封装为 UUID 凭据。
     * @param Value 待解析的 UUID 文本。
     * @return 成功返回凭据，文本无效时返回 InvalidCredential。
     */
    [[nodiscard]] auto PrepareAccountCredential(std::string_view Value)
        -> std::expected<Prism::Account::Credential, Prism::Contract::ProviderFailure>;

    /** @brief 准备 VLESS provider 所需的配置和服务。 */
    struct ProviderRequest final
    {
        /** @brief provider 实例名称。 */
        std::string Instance;
        /** @brief 认证服务与凭据索引。 */
        Prism::Contract::AuthServices Authentication;
        /** @brief 包服务。 */
        Prism::Contract::DatagramServices Datagrams;
        /** @brief 当前 generation 的使用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState;
        /** @brief 驱动接入与路由活动的执行器。 */
        boost::asio::any_io_executor Executor;
        /** @brief 是否允许协议处理 UDP。 */
        bool EnableUdp;
    };

    /** @brief 已准备的 VLESS provider 材料。 */
    struct PreparedBinding final
    {
        /** @brief provider 实例名称。 */
        std::string Instance;
        /** @brief 服务端协议配置。 */
        ServerConfig Configuration;
        /** @brief 包服务。 */
        Prism::Contract::DatagramServices Datagrams;
        /** @brief 保持有效的 generation。 */
        Prism::Foundation::GenerationPin Generation;
        /** @brief 当前 generation 的使用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState;
        /** @brief 驱动接入与路由活动的执行器。 */
        boost::asio::any_io_executor Executor;
    };

    /** @brief 共享 VLESS provider 材料并管理接入退休。 */
    class Binding final : public std::enable_shared_from_this<Binding>
    {
        /** @brief 持有接入预约与会话退休的生命周期类型。 */
        using Lifetime = Prism::Protocols::ProviderLife<PreparedBinding>;

    public:
        /** @brief 持有接入预约与会话退休票据。 */
        using AcceptAttempt = Lifetime::AcceptAttempt;

        /** @brief 请求关闭绑定；物理退休由排空和状态查询确认。 */
        /** @brief 销毁 Vless provider 绑定。 */
        ~Binding();

        /**
         * @brief 禁止复制 provider 绑定。
         * @param 1 不可复制的绑定。
         */
        Binding(const Binding&) = delete;

        /**
         * @brief 禁止复制赋值 provider 绑定。
         * @param 1 不可复制的绑定。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const Binding&) -> Binding& = delete;

        /**
         * @brief 基于当前 binding 创建入站工厂。
         * @param Route 路由选项及可选 mux 根绑定。
         * @return 成功返回工厂；材料已释放或 mux 无法登记时返回空指针。
         */
        [[nodiscard]] auto WithIngress(IngressRoute Route) const
            -> std::shared_ptr<Ingress>;

        /**
         * @brief 为入站载体预约接入活动。
         * @param Inbound 接入活动共享持有的载体。
         * @return 成功返回接入预约；关闭或预约失败时返回错误。
         */
        [[nodiscard]] auto Begin(Prism::SharedIoTransport Inbound) const
            -> std::expected<AcceptAttempt, Prism::Fault::Failure>;

        /**
         * @brief 获取当前 provider 材料。
         * @return 共享材料；完成物理退休并清理材料后为空。
         */
        [[nodiscard]] auto Material() const noexcept
            -> std::shared_ptr<const PreparedBinding>
        {
            return Lifetime_->Material();
        }

        /**
         * @brief 获取当前 generation 使用状态。
         * @return 共享使用状态；完成物理退休并清理材料后为空。
         */
        [[nodiscard]] auto GenerationUseState() const noexcept
            -> std::shared_ptr<Prism::Foundation::GenerationUseState>
        {
            return Lifetime_->UseState();
        }

        /** @brief 封止新接入并请求关闭已登记会话和 mux。 */
        auto Close() const noexcept
            -> void;

        /**
         * @brief 关闭并等待接入、会话和 mux 退休。
         * @return 等待完成后返回结果；并发排空或退休失败时返回错误。
         */
        [[nodiscard]] auto Drain() const
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 检查关闭与物理退休是否完成。
         * @return 已关闭且材料清理和物理退休完成时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool
        {
            return Lifetime_->IsRetired();
        }

        /**
         * @brief 获取已记录的持久排空错误。
         * @return 已记录的错误；没有错误时返回成功状态。
         */
        [[nodiscard]] auto DrainFailure() const noexcept
            -> Prism::Fault::Failure
        {
            return Lifetime_->DrainFailure();
        }

    private:
        /**
         * @brief 创建共享 VLESS provider 绑定。
         * @param Prepared 按值移交的准备材料。
         * @return 新建的只读绑定。
         */
        friend auto BindProvider(PreparedBinding Prepared)
            -> std::shared_ptr<const Binding>;
        friend class Ingress;

        /**
         * @brief 以已准备材料创建绑定的生命周期状态。
         * @param Value 按值移交的 provider 材料。
         */
        explicit Binding(PreparedBinding Value);

        /**
         * @brief 以不可变材料创建 provider 生命周期状态。
         * @param Value 按值移交的 provider 材料。
         * @return 新建的共享生命周期状态；分配失败时可能抛出异常。
         */
        [[nodiscard]] static auto MakeLifetime(PreparedBinding Value)
            -> std::shared_ptr<Lifetime>;

        /** @brief 共享持有的接入与会话退休生命周期状态。 */
        std::shared_ptr<Lifetime> Lifetime_;
    };

    /**
     * @brief 为已准备的 provider 材料创建共享 binding。
     * @param Prepared 要移入 binding 的材料。
     * @return 新建的 binding。
     */
    [[nodiscard]] auto BindProvider(PreparedBinding Prepared)
        -> std::shared_ptr<const Binding>;

    /**
     * @brief 校验服务并选取首个可用 UUID 凭据。
     * @param Request provider 配置和服务。
     * @return 成功返回材料，缺少服务或凭据时返回相应错误。
     */
    [[nodiscard]] auto PrepareProviderBinding(ProviderRequest Request)
        -> std::expected<PreparedBinding, Prism::Contract::ProviderFailure>;
} // namespace Prism::Vless
