/**
 * @file SnapshotBuilder.hpp
 * @brief Operations 管理查询共享的账户与入口快照构造器。
 */

#pragma once

#include <Prism/Application/Admin/Model/Admin.hpp>
#include <Prism/Application/Configuration/Model/Config.hpp>
#include <Prism/Application/ProtocolProfile.hpp>
#include <Prism/Application/RunSnapshot.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Contracts/Ingress/Protocol.hpp>
#include <Prism/Contracts/Services/AdmissionAuth.hpp>
#include <Prism/Telemetry/Statistics/Analysis/Snapshots.hpp>
#include <Prism/Telemetry/Statistics/EventRing.hpp>
#include <Prism/Telemetry/Statistics/FlowDelta.hpp>
#include <Prism/Telemetry/Statistics/FlowHistogram.hpp>
#include <Prism/Telemetry/Statistics/SparseCounter.hpp>
#include <Prism/Telemetry/Statistics/Types.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Application::OperationsManagementQueries
{
    /** @brief 管理查询使用的应用运行状态类型。 */
    using RuntimeState = Prism::Application::App::AppState;

    /**
     * @brief 按标识查找配置协议。
     * @param Configuration 借用的配置。
     * @param Id 调用期间借用的协议标识。
     * @return 匹配项的借用指针；未找到时为空，配置修改或销毁后不得继续使用。
     */
    [[nodiscard]] auto FindProtocol(const Prism::Application::Configuration::PrismConfig& Configuration,
        std::string_view Id)
        -> const Prism::Contract::ProtocolConfig*;

    /**
     * @brief 按标识查找配置载体。
     * @param Configuration 借用的配置。
     * @param Id 调用期间借用的载体标识。
     * @return 匹配项的借用指针；未找到时为空，配置修改或销毁后不得继续使用。
     */
    [[nodiscard]] auto FindCarrier(const Prism::Application::Configuration::PrismConfig& Configuration,
        std::string_view Id)
        -> const Prism::Contract::TransportConfig*;

    /**
     * @brief 判断协议绑定是否适用于给定传输名称。
     * @param Binding 协议绑定配置。
     * @param Protocol 对应协议配置。
     * @param Transport 调用期间借用的传输名称。
     * @return tcp 要求 TCP 启用且非 QUIC；quic 要求 UDP 启用且为 QUIC；其他名称按非 QUIC UDP 判断。
     */
    [[nodiscard]] auto BindingMatchesTransport(const Prism::Contract::ProtocolBindingConfiguration& Binding,
        const Prism::Contract::ProtocolConfig& Protocol, std::string_view Transport)
        -> bool;

    /** @brief 同一 generation 与 admission 发布记录下的账户只读事实。 */
    struct ManagementAccountSnapshotContext final
    {
        /** @brief 借用的运行时句柄，须在本上下文使用期间有效。 */
        const std::shared_ptr<RuntimeState>& State;
        /** @brief 共享持有的发布代次。 */
        std::shared_ptr<const Prism::Application::RunGenSnap> Generation;
        /** @brief 同一发布记录的账户准入快照。 */
        Prism::Contract::AdmissionAuth::SnapshotPin Admission;
    };

    /**
     * @brief 从账户绑定和发布记录构造账户值快照。
     * @tparam BindingValue 可访问账户身份、运行态和材料的绑定类型。
     * @param Snapshot 同步借用的非空运行时、代次和准入快照。
     * @param Binding 同步借用的有效账户绑定。
     * @return 按值持有的账户快照。
     */
    template <typename BindingValue>
    [[nodiscard]] inline auto MakeAccountValue(const ManagementAccountSnapshotContext& Snapshot,
        const BindingValue& Binding)
        -> Prism::Operations::AccountSnapshot
    {
        Prism::Operations::AccountSnapshot Item;
        Item.Id = Binding->AccountId();
        Item.Generation = Snapshot.Generation->Id();
        Item.ActiveSessions = Binding->Runtime()->ActiveConnections();
        Item.Label = std::string(Binding->Materials()->DisplayIdentity());
        const auto& Configured = Snapshot.Generation->Generation->Configuration().Accounts;
        const auto Entry = std::find_if(Configured.begin(), Configured.end(),
            [&Item](const auto& Value) { return Value.Id == Item.Label; });
        if (Entry != Configured.end())
            Item.GroupId = Entry->GroupId;
        Item.Revoked = !Snapshot.Admission->IsAdmitted(Item.Id);
        if (Snapshot.State->Traffic)
            Item.Traffic = Snapshot.State->Traffic->Value(Prism::Statistics::Scope::Account, Item.Id.Value());
        return Item;
    }

    /** @brief 将账户绑定转换后追加到管理快照。 */
    struct AccountSnapshotCollector final
    {
        /** @brief 接收账户快照的借用列表。 */
        std::vector<Prism::Operations::AccountSnapshot>& Values;
        /** @brief 借用的同一发布记录上下文。 */
        const ManagementAccountSnapshotContext& Snapshot;

        /**
         * @brief 转换并追加一个账户绑定。
         * @tparam BindingValue 账户绑定类型。
         * @param Binding 同步借用的有效账户绑定。
         */
        template <typename BindingValue>
        auto operator()(const BindingValue& Binding) const
            -> void
        {
            Values.push_back(MakeAccountValue(Snapshot, Binding));
        }
    };

    /** @brief 一个传输入口的配置身份与当前运行状态。 */
    struct IngressTransportSnapshot final
    {
        /** @brief 借用的传输名称，须在快照使用期间有效。 */
        std::string_view Transport;
        /** @brief 对应入口的就绪状态。 */
        bool Ready;
        /** @brief 可选的实际绑定地址。 */
        std::optional<std::string> BoundAddress;
        /** @brief 可选的活动连接数。 */
        std::optional<std::uint64_t> ActiveConnections;
    };

    /**
     * @brief 生成拥有型 listener 地址文本并保留 IPv6 方括号。
     * @param Endpoint 同步借用的端点。
     * @return 地址和端口组成的文本。
     */
    [[nodiscard]] inline auto FormatIngressEndpoint(const auto& Endpoint)
        -> std::string
    {
        auto Address = Endpoint.address().to_string();
        if (Address.find(':') != std::string::npos)
        {
            Address = "[" + Address + "]";
        }
        return Address + ":" + std::to_string(Endpoint.port());
    }

    /** @brief 把配置绑定和入口运行状态投影为 owning 管理快照。 */
    struct IngressSnapshotBuilder final
    {
        /** @brief 构造快照期间借用的配置。 */
        const Prism::Application::Configuration::PrismConfig& Configuration;
        /** @brief 接收结果的借用列表。 */
        std::vector<Prism::Operations::IngressSnapshot>& Values;

        /**
         * @brief 为一组端点追加管理快照。
         * @tparam EndpointCollection 端点集合类型。
         * @param Endpoints 同步借用的配置端点。
         * @param Runtime 首个端点使用的运行状态。
         * @note 后续端点不继承绑定地址、连接数和就绪状态。
         */
        template <typename EndpointCollection>
        auto Append(const EndpointCollection& Endpoints, const IngressTransportSnapshot& Runtime) const
            -> void
        {
            for (std::size_t Index = 0; Index < Endpoints.size(); ++Index)
            {
                auto EndpointRuntime = Runtime;
                if (Index != 0U)
                {
                    EndpointRuntime.Ready = false;
                    EndpointRuntime.BoundAddress.reset();
                    EndpointRuntime.ActiveConnections.reset();
                }
                AppendOne(Endpoints[Index], EndpointRuntime);
            }
        }

        /**
         * @brief 按每个 listener 的实际状态生成 TCP 入口快照。
         * @tparam EndpointCollection 配置端点集合类型。
         * @tparam ListenerCollection 监听器集合类型。
         * @param Endpoints 同步借用的配置端点。
         * @param Listeners 同步借用的监听器集合。
         */
        template <typename EndpointCollection, typename ListenerCollection>
        auto AppendTcp(const EndpointCollection& Endpoints, const ListenerCollection& Listeners) const
            -> void
        {
            for (std::size_t Index = 0; Index < Endpoints.size(); ++Index)
            {
                IngressTransportSnapshot Runtime{"tcp", false, std::nullopt, std::nullopt};
                if (Index < Listeners.size() && Listeners[Index])
                {
                    const auto& Listener = *Listeners[Index];
                    Runtime.Ready = Listener.IsReady();
                    if (Runtime.Ready)
                    {
                        Runtime.BoundAddress = FormatIngressEndpoint(Listener.LocalEndpoint());
                    }
                }
                AppendOne(Endpoints[Index], Runtime);
            }
        }

        /**
         * @brief 根据一个端点与运行状态追加入口快照。
         * @tparam EndpointValue 配置端点类型。
         * @param Endpoint 同步借用的配置端点。
         * @param Runtime 同步借用的入口运行状态。
         * @note TCP 识别配置选择失败时仍追加入口，但不添加候选名称。
         */
        template <typename EndpointValue>
        auto AppendOne(const EndpointValue& Endpoint, const IngressTransportSnapshot& Runtime) const
            -> void
        {
            Prism::Operations::IngressSnapshot Item;
            Item.Id = Endpoint.Id;
            Item.Transport = std::string(Runtime.Transport);
            Item.ConfiguredAddress = Endpoint.Address + ":" + std::to_string(Endpoint.Port);
            Item.BoundAddress = Runtime.BoundAddress;
            Item.Ready = Runtime.Ready;
            Item.ActiveConnections = Runtime.ActiveConnections;
            if (Runtime.Transport == "tcp")
            {
                auto Definition =
                    Prism::Application::ProtocolProfile::MakeTcpRecognitionConfig(Configuration);
                const auto Selected =
                    Prism::Application::ProtocolProfile::ApplyListenerRecognition(Definition, Endpoint, 0U);
                if (Selected)
                {
                    for (const auto& Candidate : Definition.Candidates)
                    {
                        const auto* Protocol = FindProtocol(Configuration, Candidate.ProtocolId);
                        if (Protocol)
                            Item.Protocols.push_back(Protocol->Name);
                        if (!Candidate.CarrierId.empty())
                        {
                            const auto* Carrier = FindCarrier(Configuration, Candidate.CarrierId);
                            if (Carrier)
                            {
                                Item.Carriers.push_back(Carrier->Name);
                            }
                            else
                            {
                                Item.Carriers.push_back(Candidate.CarrierId);
                            }
                        }
                    }
                }
                Values.push_back(std::move(Item));
                return;
            }
            for (const auto& Binding : Configuration.ProtocolBindings)
            {
                const auto* Protocol = FindProtocol(Configuration, Binding.ProtocolId);
                if (!Protocol || !BindingMatchesTransport(Binding, *Protocol, Runtime.Transport))
                {
                    continue;
                }
                Item.Protocols.push_back(Protocol->Name);
                if (Binding.CarrierId)
                {
                    const auto* Carrier = FindCarrier(Configuration, *Binding.CarrierId);
                    if (Carrier)
                    {
                        Item.Carriers.push_back(Carrier->Name);
                    }
                    else
                    {
                        Item.Carriers.push_back(*Binding.CarrierId);
                    }
                }
            }
            Values.push_back(std::move(Item));
        }
    };

    /** @brief 一次入口查询所需的 query、健康读数与 correlation。 */
    struct IngressesQueryRequest final
    {
        /** @brief 借用的入口分页条件。 */
        const Prism::Operations::IngressesRead& Query;
        /** @brief 借用的当前健康快照。 */
        const Prism::Statistics::HealthSnapshot& Health;
        /** @brief 请求关联标识。 */
        Prism::RequestId Correlation;
    };
} // namespace Prism::Application::OperationsManagementQueries
