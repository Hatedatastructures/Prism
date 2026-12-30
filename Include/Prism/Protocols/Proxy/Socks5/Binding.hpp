/**
 * @file Binding.hpp
 * @brief SOCKS5 唯一工厂与活动 association owner。
 */
#pragma once
#include <Prism/Account/Auth/Credential.hpp>
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Contracts/Ingress/ProviderFailure.hpp>
#include <Prism/Contracts/Packet/Service.hpp>
#include <Prism/Contracts/Plane/DataPlane.hpp>
#include <Prism/Contracts/Plane/RequestMetadata.hpp>
#include <Prism/Contracts/Plane/StreamFactory.hpp>
#include <Prism/Contracts/Services/Auth.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Protocols/Common/Packet/Binding.hpp>
#include <Prism/Protocols/Common/Provider/BindLifecycle.hpp>
#include <Prism/Protocols/Proxy/Socks5/Socks5.hpp>
#include <Prism/Protocols/Multiplex/RootBind.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <expected>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Socks5
{
    /** @brief 保存 SOCKS5 实例、代次和服务端配置。 */
    struct Preparation final
    {
        /** @brief SOCKS5 协议实例名称。 */
        std::string Instance;
        /** @brief 本次准备使用的配置代次共享 pin。 */
        Prism::Foundation::GenerationPin Generation;
        /** @brief SOCKS5 服务端协议配置。 */
        ServerConfig Config;
    };

    /** @brief 保存绑定使用的执行器、认证与包服务。 */
    struct BindingServices final
    {
        /** @brief 驱动绑定活动生命周期的执行器。 */
        boost::asio::any_io_executor Executor;
        /** @brief 准备阶段校验代次的认证器和凭据服务。 */
        Prism::Contract::AuthServices Authentication;
        /** @brief 包解析和转发相关服务。 */
        Prism::Contract::DatagramServices Datagrams;
    };

    /** @brief 拥有已校验配置和服务，不持有活动 socket。 */
    struct Prepared final
    {
        /** @brief 已准备的实例、代次和协议配置。 */
        Preparation Input;
        /** @brief 与配置配套的执行器和共享服务。 */
        BindingServices Services;

        /**
         * @brief 移入配置和服务形成准备材料。
         * @param InputValue 按值接收的实例、代次和配置。
         * @param ServiceValue 按值接收的执行器和服务。
         */
        Prepared(Preparation InputValue, BindingServices ServiceValue)
            : Input(std::move(InputValue)), Services(std::move(ServiceValue))
        {
        }

        /**
         * @brief 移动准备材料。
         * @param 1 要移交的材料。
         */
        Prepared(Prepared&&) = default;

        /**
         * @brief 移动赋值准备材料。
         * @param 1 要移交的材料。
         * @return 当前材料的引用。
         */
        auto operator=(Prepared&&) -> Prepared& = default;

        /**
         * @brief 禁止复制准备材料。
         * @param 1 被禁止复制的材料。
         */
        Prepared(const Prepared&) = delete;
    };

    /**
     * @brief 校验配置并绑定服务，不创建活动网络资源。
     * @param Input 按值传入的配置和 generation。
     * @param Services 按值传入的执行器、认证和包服务。
     * @return 成功返回准备后的材料；配置或服务不匹配时返回错误。
     */
    [[nodiscard]] auto Prepare(Preparation Input, BindingServices Services)
        -> std::expected<Prepared, Prism::Contract::ProviderFailure>;

    /**
     * @brief 使用控制连接和包服务创建 UDP 关联。
     * @param Carrier 非空的控制连接共享句柄。
     * @param Binding 按值传入的包服务和观察信息。
     * @return 新建的 UDP 关联共享句柄。
     */
    [[nodiscard]] auto MakeDatagramSession(std::shared_ptr<Conn<>> Carrier,
        Prism::Protocols::DatagramBinding Binding)
        -> std::shared_ptr<UdpAssoc>;

    /**
     * @brief 将密码文本封装为账户凭据。
     * @param Value 密码文本。
     * @return 创建的账户凭据。
     */
    [[nodiscard]] auto PrepareAccountCredential(std::string_view Value)
        -> Prism::Account::Credential;

    /**
     * @brief 原 prepared 材料、活动资源与冷 mux factory 的唯一共享关闭 owner。
     * @note 派生视图共享材料与生命周期；关闭请求和退休完成是两个阶段。
     * @note Add 只允许监听前控制线程调用；MuxFactories 是普通 vector，不承诺与 Add
     *       或 Close 的任意并发顺序。每次 Drain waiter 保存自己的 shared factory snapshot，
     *       因此清空原 vector 不会使该 waiter 的跨 await 遍历失效。
     */
    struct BindingState final
    {
        /**
         * @brief 消耗 Prepared，并以其服务 executor 和 generation 建立共享生命周期。
         * @param Value 按值传入并移动，state 接管该 Prepared 值且不复制其中材料；其他独立
         *        shared service handle 的外部 ownership 仍遵循原 shared_ptr 契约。
         * @note 分配或服务 owner 构造异常直接传播；构造阶段没有异步取消点或半关闭。
         */
        explicit BindingState(Prepared Value);

        /** @brief 只提交关闭请求；不等待活动 I/O，实际载体仍由各自 executor 关闭。 */
        ~BindingState();

        /**
         * @brief 封止新的 activity，并请求已登记 mux root 与原 binding activity 取消。
         * @note 调用不会等待，最终关闭由各资源的 owner 完成。
         * @note noexcept 只覆盖本层请求；关闭失败由 BindLifecycle::Drain 报告。Drain
         *       会使用本次调用的 shared factory snapshot，避免另一 waiter 清空原 vector
         *       影响跨 await 遍历；Add/Close/Drain 的一般并发顺序仍未承诺。
         */
        auto Close() noexcept
            -> void;

        /**
         * @brief 查询 binding 与所有 mux root 是否已退休。
         * @return 全部退休时为 true，否则为 false。
         * @note 此查询不检查 Material 是否已清空。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

        /**
         * @brief 等待登记的 root 和活动排空，并按结果清空 state 的材料句柄。
         * @return expected<void, Fault::Failure>；保留首个原始类型化原因。错误返回后只有
         *        IsRetired 确认所有 root/activity 退栈时才清理 material。
         * @note 调用者必须驱动相关 Asio executor；本方法没有 stop_token，也不承诺
         *       Add/Close 与 Drain 的任意并发顺序。每个 Drain waiter 独立保存本次
         *       factory snapshot，原 vector 只在所有 owner 等待后清空。
         */
        auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 在监听前控制线程注册不可变 wire 选择；热 Accept 从不修改目录。
         * @param Factory 按值接收 RootBind 共享句柄；成功后 state 登记共享关闭责任，
         *        Mux view 与 caller 仍可保有同一 shared handle。
         * @return 非空且 state 未关闭时返回 true；空句柄或已关闭返回 false。
         * @note vector 扩容异常不在此处转成 typed failure；没有冷取消点、stream 半关闭
         *       或跨线程同步保证。
         */
        auto Add(std::shared_ptr<Prism::Mux::RootBind> Factory)
            -> bool;
        /** @brief 可免跨核争用读取的共享准备材料；满足排空清理条件后置空。 */
        Prism::Executor::ShardedSharedPtr<const Prepared> Material;
        /** @brief 跟踪接入活动及其关闭退休的共享生命周期。 */
        std::shared_ptr<Prism::Protocols::BindLifecycle> Lifetime;
        /** @brief 监听前登记的 mux 根工厂；满足排空清理条件后清空。 */
        std::vector<std::shared_ptr<Prism::Mux::RootBind>> MuxFactories;
    };

    /**
     * @brief 接管 Prepared 的 SOCKS5 StreamFactory，并提供冷 admission 派生 view。
     * @note 发布后的数据面由各自的 owner 负责最终关闭。
     */
    class Binding final : public Prism::Contract::StreamFactory
    {
    public:
        /** @brief 监听前派生的 command policy；Mux 与 UDP 能力共享同一 material owner。 */
        struct AdmissionPolicy final
        {
            /** @brief 此视图使用的可选 mux 根绑定。 */
            std::shared_ptr<Prism::Mux::RootBind> Mux;
            /** @brief 可选 UDP 策略；WithAdmission 中为空时继承当前视图。 */
            std::optional<bool> UdpEnabled;
        };

        /**
         * @brief 接管准备材料并创建共享 SOCKS5 绑定。
         * @param Value 按值接收的准备材料。
         * @param Token 用于取消绑定的停止令牌。
         * @return 成功返回绑定，失败返回 provider 错误。
         */
        friend auto Bind(Prepared Value, std::stop_token Token)
            -> std::expected<std::shared_ptr<Binding>, Prism::Contract::ProviderFailure>;
        /**
         * @brief 接管准备材料，创建共享状态并采用配置中的 UDP 策略。
         * @param Value 按值接收的准备材料。
         */
        explicit Binding(Prepared Value);

        /**
         * @brief 以已有共享状态和策略创建视图。
         * @param State 非空的共享绑定状态。
         * @param Policy 按值接收的 mux 和 UDP 策略；UDP 为空时使用 false。
         * @note 此构造不登记 mux 根工厂。
         */
        Binding(std::shared_ptr<BindingState> State, AdmissionPolicy Policy);

    public:
        /** @brief 释放本视图的共享状态；最后一个状态所有者释放时请求关闭。 */
        ~Binding() override = default;

        /**
         * @brief 从同一正式 producer 派生冷 admission view，共享 material 和 activity owner。
         * @param Policy 按值传入的 mux/command policy；可选 UDP 覆盖只改变该 view。
         * @return 成功返回新 view；state 已关闭或 mux 登记失败时返回空指针。
         * @note 只能在监听前控制线程调用；没有异步取消、executor 或 stream half-close；
         *       State/Binding owner 负责后续 Close/Drain，分配异常直接传播。
         */
        [[nodiscard]] auto WithAdmission(AdmissionPolicy Policy)
            -> std::shared_ptr<Binding>;

        /**
         * @brief 按值接管入站载体，完成握手后只发布一个数据面 owner。
         * @param Input 按值传入的入站载体、缓冲池和请求元数据。
         * @return 等待接入结束；成功交付数据面，失败返回相应错误。
         * @note UDP 观察信息使用请求元数据，TCP 回复使用其中的跟踪信息。
         */
        auto Accept(Prism::Contract::StreamAcceptInput Input)
            -> Net::awaitable<Prism::Contract::AcceptOutcome> override;

        /**
         * @brief 使用已准备的 admission 完成 SOCKS5 接入并交付数据面。
         * @param Input 按值接收的入站载体、缓冲池和请求元数据。
         * @param Admission 按值移交的接入对象，负责接入发布或拒绝。
         * @return 等待接入处理结束；成功交付数据面，失败返回相应错误。
         */
        auto AcceptPrepared(Prism::Contract::StreamAcceptInput Input,
            Prism::Contract::InboundAdmission Admission)
            -> Net::awaitable<Prism::Contract::AcceptOutcome>;

        /**
         * @brief 取得冷候选使用的稳定协议名。
         * @return 指向静态文本的 socks5 名称视图。
         */
        [[nodiscard]] auto Name() const
            -> std::string_view override
        {
            return "socks5";
        }

        /**
         * @brief 发出 binding、mux root 和 activity 的关闭请求。
         * @note 不等待 executor，也不主动完成 stream half-close；最终关闭者仍是已发布
         *       的 stream/association/root owner，失败由 Drain 的类型化结果报告。
         */
        auto Close() noexcept
            -> void;

        /**
         * @brief 等待 root、association 和 activity 退栈，并按结果清空 state 的材料句柄。
         * @return expected<void, Fault::Failure>；失败来自 State::Drain。
         */
        auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        /** @brief 保存已握手请求及待发布的数据面资源。 */
        struct AcceptedCommand final
        {
            /** @brief 本次请求使用的共享准备材料。 */
            std::shared_ptr<const Prepared> Material;
            /** @brief 本次接入的发布与拒绝 owner。 */
            Prism::Contract::InboundAdmission Admission;
            /** @brief 已解析的 SOCKS5 命令和目标。 */
            Prism::Socks5::Request Request;
            /** @brief 已完成 SOCKS5 握手的控制连接。 */
            Prism::Socks5::SharedConn Connection;
            /** @brief 待完成并交付的协议数据面。 */
            Prism::Contract::ProtocolDataPlane Plane;
            /** @brief 跟随请求传递的跟踪和观察元数据。 */
            Prism::Contract::RequestMetadata Metadata;
        };

        /**
         * @brief 完成握手后的 UDP、mux 或 stream 发布。
         * @param Accepted 按值移交的请求、连接、材料与接入状态。
         * @return 等待发布或拒绝结束；成功交付数据面，失败返回相应错误。
         */
        auto CompleteAccepted(AcceptedCommand Accepted)
            -> Net::awaitable<Prism::Contract::AcceptOutcome>;

    public:
        /**
         * @brief 查询共享状态及其登记的 mux root 是否均已退休。
         * @return 全部退休时为 true，否则为 false。
         * @note 此查询不检查 Material 是否已清空。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool
        {
            return State_->IsRetired();
        }

    private:
        /** @brief 当前视图的 UDP 命令开关。 */
        bool UdpEnabled_{false};
        /** @brief 视图共享的材料及活动生命周期状态。 */
        std::shared_ptr<BindingState> State_;
        /** @brief 当前视图选择的 mux 根绑定，可为空。 */
        std::shared_ptr<Prism::Mux::RootBind> Mux_;
    };

    /**
     * @brief 消耗单次 Prepared，复核 stop 后发布唯一 Binding。
     * @param Value 按值移动进入 Prepare；成功后认证材料由 BindingState 持有。
     * @param Stop 按值读取的冷构造取消请求；在 Prepare 前后各检查一次，不取消网络 I/O。
     * @return 成功返回 owning Binding；stop 返回 typed ProviderError::Cancelled，Prepare
     *         的失败原样传播，后置取消会先关闭已创建 binding；异常不转为成功值。
     * @note 这是同步冷路径，没有 stream 半关闭；运行期关闭由 Binding::Close/Drain 和
     *       实际 protocol owner 完成，调用线程负责相关控制 executor。
     */
    [[nodiscard]] auto Bind(Prepared Value, std::stop_token Stop)
        -> std::expected<std::shared_ptr<Binding>, Prism::Contract::ProviderFailure>;
} // namespace Prism::Socks5
