/**
 * @file Binding.hpp
 * @brief SS2022 prepared 凭据集合的真实 TCP/raw UDP 工厂及最终关闭 owner。
 */
#pragma once
#include <Prism/Account/Auth/Credential.hpp>
#include <Prism/Contracts/Ingress/ProviderFailure.hpp>
#include <Prism/Contracts/Packet/Association.hpp>
#include <Prism/Contracts/Packet/Egress.hpp>
#include <Prism/Contracts/Packet/Raw.hpp>
#include <Prism/Contracts/Plane/DataPlane.hpp>
#include <Prism/Contracts/Plane/StreamFactory.hpp>
#include <Prism/Contracts/Services/Auth.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Protocols/Common/Provider/BindLifecycle.hpp>
#include <Prism/Protocols/Common/Provider/CredentialPin.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Shadowsocks2022.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Types.hpp>
#include <Prism/Protocols/Multiplex/RootBind.hpp>

#include <boost/asio/awaitable.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Shadowsocks2022
{
    /** @brief SS2022 实例的 TCP 和原始 UDP 配置。 */
    struct BindingConfig final
    {
        /** @brief 是否启用 TCP 接入。 */
        bool EnableTcp{true};
        /** @brief 是否启用原始 UDP 接入。 */
        bool RawUdp{false};
        /** @brief 认证时间戳允许的误差，单位为秒，必须在 1 至 30 之间。 */
        std::uint64_t TimeWindow{MaxTimestampSkewSeconds};
        /** @brief UDP 转发操作的期限。 */
        std::chrono::milliseconds RelayTimeout{2000};
        /** @brief UDP 对端会话的空闲期限。 */
        std::chrono::milliseconds PeerIdleTimeout{60000};
        /** @brief 最多保留的 UDP 对端数量。 */
        std::size_t MaxPeers{1024};
    };

    /** @brief 一次实例材料准备的配置。 */
    struct Preparation final
    {
        /** @brief 实例名称。 */
        std::string Instance;
        /** @brief 账户和绑定所属的 generation 句柄。 */
        Prism::Foundation::GenerationPin Generation;
        /** @brief TCP 和 UDP 配置。 */
        BindingConfig Config;
    };

    /** @brief SS2022 实例使用的网络、认证和观测服务。 */
    struct BindingServices final
    {
        /** @brief 协议绑定使用的执行器。 */
        Net::any_io_executor Executor;
        /** @brief generation 对应的认证服务。 */
        Prism::Contract::AuthServices Authentication;
        /** @brief UDP 关联工厂的共享句柄。 */
        std::shared_ptr<Prism::Contract::DatagramAssociationFactory> Associations;
        /** @brief UDP 包发送服务的共享句柄。 */
        std::shared_ptr<Prism::Contract::DatagramSender> Sender;
        /** @brief 流量观测服务的共享句柄。 */
        std::shared_ptr<Prism::Foundation::FlowSink> Traffic;
    };

    /** @brief 持有实例配置、服务和账户凭据的准备结果。 */
    struct Prepared final
    {
        /** @brief 实例配置和 generation。 */
        Preparation Input;
        /** @brief 实例服务句柄。 */
        BindingServices Services;
        /** @brief 固定账户材料及其 generation 的凭据列表。 */
        std::vector<Prism::Protocols::CredentialPin> Credentials;

        /**
         * @brief 按值接管配置和服务。
         * @param InputValue 实例配置。
         * @param ServicesValue 实例服务。
         */
        Prepared(Preparation InputValue, BindingServices ServicesValue)
            : Input(std::move(InputValue)), Services(std::move(ServicesValue))
        {
        }

        /**
         * @brief 移交准备结果。
         * @param 1 被移交的准备结果。
         */
        Prepared(Prepared&&) = default;

        /**
         * @brief 移交并替换准备结果。
         * @param 1 被移交的准备结果。
         * @return 当前准备结果的引用。
         */
        auto operator=(Prepared&&) -> Prepared& = default;

        /**
         * @brief 准备结果不可复制。
         * @param 1 不可复制的准备结果。
         */
        Prepared(const Prepared&) = delete;
    };

    /**
     * @brief 校验实例配置、服务和凭据并准备绑定材料。
     * @param Input 按值传入的实例配置和 generation。
     * @param Services 按值传入的实例服务。
     * @return 成功返回持有材料的准备结果；失败返回 provider 错误。
     */
    [[nodiscard]] auto Prepare(Preparation Input, BindingServices Services)
        -> std::expected<Prepared, Prism::Contract::ProviderFailure>;

    /**
     * @brief 复制协议使用的 16 字节预共享密钥。
     * @param Record 借用的账户材料，凭据内容须至少包含 16 字节。
     * @return 按值拥有的密钥字节。
     */
    [[nodiscard]] auto WireKey(const Prism::Protocols::CredentialPin& Record)
        -> std::array<std::uint8_t, 16>;
} // namespace Prism::Shadowsocks2022

#include <Prism/Protocols/Proxy/Shadowsocks2022/Gateway.hpp>

namespace Prism::Shadowsocks2022
{
    /**
     * @brief 将 SS2022 PSK 文本解析为账户凭据。
     * @param Value 调用期间借用的 PSK 文本。
     * @return 成功返回拥有密钥的凭据；解析失败返回 provider 错误。
     */
    [[nodiscard]] auto PrepareAccountCredential(std::string_view Value)
        -> std::expected<Prism::Account::Credential, Prism::Contract::ProviderFailure>;

    /**
     * @brief 共享 SS2022 准备材料、包网关与活动状态。
     * @details 关闭请求和排空分别由各 owner 执行。
     * @note Add 只在监听前的控制线程调用；Add、Close 和 Drain 不承诺任意并发顺序。
     *       每个 Drain 调用持有自己的 factory 快照。
     */
    struct BindingState final
    {
        /**
         * @brief 接管准备结果并建立生命周期状态。
         * @param Value 按值传入的配置、服务和凭据材料。
         * @note RawUdp 为真时同时创建包网关；分配或构造异常直接传播。
         */
        explicit BindingState(Prepared Value);

        /** @brief 只提交关闭请求；不等待 activity、gateway 或 mux root。 */
        ~BindingState();

        /**
         * @brief 封止新活动并请求关闭网关和已登记的 mux root。
         * @note 关闭请求不等待资源排空，结果由 Drain 报告。
         */
        auto Close() noexcept
            -> void;

        /**
         * @brief 查询所有绑定资源是否退休。
         * @return TCP 活动、包网关和各 mux root 均退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

        /**
         * @brief 请求关闭并依次等待 mux root、包网关和活动排空。
         * @return 等待结束；成功无值，失败返回首个错误。
         * @note 成功时清理材料；失败时仅在 IsRetired 为真时清理，否则保留材料。
         *       调用者须驱动绑定执行器。
         */
        auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 只由监听前控制线程注册 cold wire factory，热 Accept 不写集合。
         * @param Factory 按值接收 RootBind 共享句柄；state 登记共享关闭责任，Mux view
         *        与 caller 仍可保有同一 shared handle。
         * @return Factory 非空且 state 未关闭时返回 true，否则返回 false。
         * @note vector 分配异常直接传播；没有冷取消、stream half-close 或并发访问保证。
         */
        auto Add(std::shared_ptr<Prism::Mux::RootBind> Factory)
            -> bool;
        /** @brief 当前共享的实例准备材料（64 分片免跨核争用）。 */
        Prism::Executor::ShardedSharedPtr<const Prepared> Material;
        /** @brief TCP 活动和 generation 的生命周期。 */
        std::shared_ptr<Prism::Protocols::BindLifecycle> Lifetime;
        /** @brief 启用原始 UDP 时创建的包网关。 */
        std::shared_ptr<Ss2022Gateway> Gateway;
        /** @brief 监听前登记的 mux root 工厂。 */
        std::vector<std::shared_ptr<Prism::Mux::RootBind>> MuxFactories;
    };

    /**
     * @brief 共享认证材料、TCP 接入和 UDP 网关的 SS2022 工厂。
     * @details Close 请求关闭，Drain 等待排空。
     */
    class Binding final : public Prism::Contract::StreamFactory
    {
    private:
        /**
         * @brief 接管准备材料并创建共享 SS2022 绑定。
         * @param Value 按值接收的准备材料。
         * @param Token 用于取消绑定的停止令牌。
         * @return 成功返回绑定，失败返回 provider 错误。
         */
        friend auto Bind(Prepared Value, std::stop_token Token)
            -> std::expected<std::shared_ptr<Binding>, Prism::Contract::ProviderFailure>;
        /**
         * @brief 从准备结果创建绑定。
         * @param Value 按值传入的实例材料。
         */
        explicit Binding(Prepared Value);

        /**
         * @brief 创建共享状态的 mux 绑定视图。
         * @param State 共享绑定状态。
         * @param Mux 使用的 mux root 工厂。
         */
        Binding(std::shared_ptr<BindingState> State, std::shared_ptr<Prism::Mux::RootBind> Mux);

    public:
        /** @brief 释放绑定视图持有的共享句柄。 */
        ~Binding() override = default;

        /**
         * @brief 从同一 prepared producer 派生 cold wire view，不复制 credential trial 或 lease。
         * @param Mux 按值传入的 RootBind；注册后由共享 state 负责关闭。
         * @return state 已关闭或 Mux 为空时返回空指针，否则返回共享材料的 owning view。
         * @note 只在监听前控制线程调用；无异步取消或半关闭，分配异常直接传播。
         */
        [[nodiscard]] auto WithMux(std::shared_ptr<Prism::Mux::RootBind> Mux)
            -> std::shared_ptr<Binding>;

        /**
         * @brief 同步借用 wire 字节进行候选检查，不取 account quota/rate lease。
         * @param Bytes 只借用到同步返回；调用者必须在调用期间保持 span 指向的存储有效。
         * @return NotOpen 表示 state/material 不可用，否则返回 InspectTcp 的 typed wire 结果。
         * @note 纯 cold CPU 检查，不进入 packet/frame 热路径、认证器或 stream half-close；
         *       异常边界不在此处转换。
         */
        [[nodiscard]] auto Inspect(std::span<const std::byte> Bytes) const
            -> Prism::Error;

        /**
         * @brief 接受 TCP 入站并执行认证候选尝试。
         * @param Input 按值传入的入站载体、缓冲和请求元数据。
         * @return 等待接入完成；成功返回数据面，失败返回准入或认证错误。
         */
        auto Accept(Prism::Contract::StreamAcceptInput Input)
            -> Net::awaitable<Prism::Contract::AcceptOutcome> override;

        /**
         * @brief 查询协议名称。
         * @return 进程生命周期内有效的 ss2022 字符串视图。
         */
        [[nodiscard]] auto Name() const
            -> std::string_view override
        {
            return "ss2022";
        }

        /**
         * @brief 返回 raw UDP ingress 的共享 handle，不转移入口 socket 的关闭权。
         * @return RawUdp 未启用时为空；否则返回由 BindingState/Gateway 共同保活的 handle。
         * @note raw datagram 没有 stream half-close；实际 gateway/binding owner 负责取消和
         *       最终关闭，调用者不能把返回值当作独立关闭 owner。
         */
        [[nodiscard]] auto RawIngress() const
            -> std::shared_ptr<Prism::Contract::RawDatagramIngress>
        {
            return State_->Gateway;
        }

        /** @brief 发出 TCP activity、mux root 与 raw gateway 的关闭请求，不等待 executor。 */
        auto Close() noexcept
            -> void;

        /**
         * @brief 查询共享绑定资源是否退休。
         * @return TCP、原始 UDP 与 mux 资源均退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool
        {
            return State_->IsRetired();
        }

        /**
         * @brief 等待 root、raw peer 与 activity 退栈后清空唯一 material。
         * @return expected<void, Fault::Failure>；调用者驱动 binding executor，失败来自 State::Drain。
         * @note 仍存活的 cold view 共享空状态，不保留 secret 副本；State::Drain 已隔离
         *       多个 waiter 的 vector 遍历，但不扩展为 Add/Close 与 Drain 的一般并发协调协议。
         */
        auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        /** @brief 所有绑定视图共享的实例状态。 */
        std::shared_ptr<BindingState> State_;
        /** @brief 当前视图使用的可选 mux root 工厂。 */
        std::shared_ptr<Prism::Mux::RootBind> Mux_;
    };

    /**
     * @brief 单次接管 Prepared，在取消时拒绝发布唯一 Binding。
     * @param Value 按值移动进入 Prepare；成功后密钥、gateway 与 activity 由 BindingState 持有。
     * @param Stop 按值读取的冷构造取消请求；只在 Prepare 前后检查，不取消网络循环。
     * @return ProviderError::Cancelled 表示 stop，Prepare 错误原样返回；后置 stop 会
     *         先 Close 已创建对象再返回失败，分配/构造异常不在此处吞掉。
     * @note 无 stream half-close；运行期最终关闭由 Binding::Close/Drain 和真实 protocol owner 完成。
     */
    [[nodiscard]] auto Bind(Prepared Value, std::stop_token Stop)
        -> std::expected<std::shared_ptr<Binding>, Prism::Contract::ProviderFailure>;
} // namespace Prism::Shadowsocks2022
