/**
 * @file Packet.hpp
 * @brief 冻结每代 raw 与 QUIC ingress 的同一包选择。
 */
#pragma once

#include <Prism/Application/Startup/Plan/Generation.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Contracts/Packet/Raw.hpp>
#include <Prism/Contracts/Packet/Select.hpp>
#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Network/Boundary/QuicBudget.hpp>
#include <Prism/Network/Packet/Listener.hpp>

#include <expected>
#include <memory>
#include <utility>
#include <vector>

namespace Prism::Application::Startup::DatagramServices
{
    namespace Net = boost::asio;
    /** @brief 启动事务持有的应用运行时共享状态。 */
    using RuntimeOwner = std::shared_ptr<App::AppState>;
    /** @brief raw datagram ingress 的不可变快照类型。 */
    using RawSnapshot = Prism::Contract::RawDatagramIngressSnapshot;
    /** @brief 同一代次使用的 datagram packet 选择类型。 */
    using Selection = Prism::Contract::DatagramSelect;
    /** @brief QUIC ingress 绑定的不可变快照类型。 */
    using QuicSnapshot = Prism::Contract::QuicIngressBindingSnapshot;
    /** @brief 数据面 provider 的失败结果类型。 */
    using ProviderFailure = Prism::Contract::ProviderFailure;

    /** @brief 冷路径准备一个不可变 generation ingress selection。 */
    struct IngressSelectionPreparation final
    {
        /** @brief 当前 generation 的 provider 绑定目录。 */
        std::shared_ptr<Prism::Composition::Provider::BoundCatalog> Providers;
        /** @brief 本次 selection 延长寿命的 generation 固定句柄。 */
        Prism::Foundation::GenerationPin Generation;
        /** @brief 与 generation 配对的使用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
        /** @brief 上一代 packet selection，用于保留仍需退休的绑定。 */
        std::shared_ptr<const Selection> Previous;
    };

    /**
     * @brief 冻结当前 raw factories 和仍被使用的旧绑定。
     * @param Request 调用期间有效的 generation、使用状态、provider 目录和上代 selection。
     * @return 新建的 raw ingress 不可变快照。
     */
    [[nodiscard]] inline auto MakeRawSnapshot(const IngressSelectionPreparation& Request)
        -> std::shared_ptr<const RawSnapshot>
    {
        std::vector<RawSnapshot::Binding> Current;
        for (const auto& Entry : Request.Providers->Entries())
        {
            if (auto Raw = Entry.Raw())
            {
                Current.push_back(RawSnapshot::Binding{std::move(Raw), Request.UseState});
            }
        }
        std::vector<RawSnapshot::Binding> Retired;
        std::shared_ptr<const RawSnapshot> Previous;
        if (Request.Previous)
            Previous = Request.Previous->Raw();
        if (Previous)
        {
            Retired.reserve(Previous->RetiredBindings().size() + Previous->Bindings().size());
            for (const auto& Binding : Previous->RetiredBindings())
            {
                const auto AdmissionsOpen = Binding.UseState && Binding.UseState->AdmissionOpen();
                if (Binding.Owner && (AdmissionsOpen || Binding.Owner->ActiveAssociationCount().value_or(1U) != 0U))
                {
                    Retired.push_back(Binding);
                }
            }
            for (const auto& Binding : Previous->Bindings())
            {
                const auto AdmissionsOpen = Binding.UseState && Binding.UseState->AdmissionOpen();
                if (Binding.Owner && (AdmissionsOpen || Binding.Owner->ActiveAssociationCount().value_or(1U) != 0U))
                {
                    Retired.push_back(Binding);
                }
            }
        }
        return std::make_shared<const RawSnapshot>(RawSnapshot::Options{Request.Generation->Id(),
            Request.UseState, std::move(Current), std::move(Retired)});
    }

    /**
     * @brief 冻结当前 QUIC listener 和 generation 身份。
     * @param Request 调用期间有效的 generation、使用状态、provider 目录和上代 selection。
     * @return 成功时返回 QUIC ingress 快照，否则返回 provider 失败。
     */
    [[nodiscard]] inline auto MakeQuicSnapshot(const IngressSelectionPreparation& Request)
        -> std::expected<std::shared_ptr<const QuicSnapshot>, ProviderFailure>
    {
        auto Bindings = Request.Providers->QuicIngressBinding();
        if (!Bindings)
        {
            return std::unexpected(Bindings.error());
        }
        Prism::Contract::RequestMetadata Metadata;
        Metadata.TaskIdentity.Generation = Request.Generation->Id();
        Metadata.TaskIdentity.WorkerId = Prism::WorkerId{};
        auto Snapshot = std::make_shared<const QuicSnapshot>(QuicSnapshot::Options{Request.Generation,
            Request.UseState, std::move(Metadata), std::move(*Bindings)});
        if (!Snapshot->IsValid())
        {
            return std::unexpected(
                ProviderFailure{Prism::Contract::ProviderError::InvalidConfiguration, {}, "Quic.Listener"});
        }
        return Snapshot;
    }

    /**
     * @brief 同时冻结当前 raw factories 与 QUIC listener identity。
     * @param Request 同一 generation、UseState、BoundCatalog 与上代 selection。
     * @return 带稳定 pointer identity 的完整 packet selection；多 QUIC listener 时返回 ProviderFailure。
     */
    [[nodiscard]] inline auto MakeIngressSelection(IngressSelectionPreparation Request)
        -> std::expected<std::shared_ptr<const Selection>, ProviderFailure>
    {
        if (!Request.Providers || !Request.Generation || !Request.UseState)
        {
            return std::unexpected(
                ProviderFailure{Prism::Contract::ProviderError::InvalidConfiguration, {}, "Quic.Listener"});
        }
        auto Raw = MakeRawSnapshot(Request);
        auto Quic = MakeQuicSnapshot(Request);
        if (!Quic)
        {
            return std::unexpected(Quic.error());
        }
        auto Result = std::make_shared<const Selection>(
            Selection::Options{Request.Generation, Request.UseState, std::move(Raw), std::move(*Quic)});
        if (!Result->Matches(Request.Generation, Request.UseState))
        {
            return std::unexpected(
                ProviderFailure{Prism::Contract::ProviderError::GenerationMismatch, {}, "Quic.Listener"});
        }
        return Result;
    }

    /** @brief 使用本包本次选择中的 QUIC binding；已知 CID 仍由同一 Registry 查旧 lease。 */
    struct QuicAdmissionRequest final
    {
        /** @brief 须有效至本次分类调用结束的数据包视图。 */
        const Prism::Boundary::BoundaryPacketView& Packet;
        /** @brief 须有效至本次分类调用结束的 QUIC ingress 快照。 */
        const std::shared_ptr<const QuicSnapshot>& Ingress;
    };

    /**
     * @brief 将未知 QUIC 数据包交给当前 ingress 的注册表处理。
     * @param Registry 弱持有的 QUIC 连接注册表。
     * @param Request 本包视图和当前 ingress 快照。
     * @return 注册表存在时返回其处理结果，否则返回 NotHandled。
     */
    [[nodiscard]] inline auto DispatchQuicAdmission(
        const std::weak_ptr<Prism::Boundary::QuicRegistry>& Registry, QuicAdmissionRequest Request)
        -> Prism::Boundary::QuicAdmissionDisposition
    {
        const auto Owner = Registry.lock();
        if (Owner)
            return Owner->Handle(Request.Packet, Request.Ingress);
        return Prism::Boundary::QuicAdmissionDisposition::NotHandled;
    }

    /**
     * @brief 将已关联连接的数据包交给注册表中的 owner。
     * @param Registry 弱持有的 QUIC 连接注册表。
     * @param Packet 调用期间有效的 Boundary 数据包视图。
     * @return 注册表存在时返回其处理结果，否则返回 NotHandled。
     */
    [[nodiscard]] inline auto DispatchKnownQuic(const std::weak_ptr<Prism::Boundary::QuicRegistry>& Registry,
        const Prism::Boundary::BoundaryPacketView& Packet)
        -> Prism::Boundary::QuicAdmissionDisposition
    {
        const auto Owner = Registry.lock();
        if (Owner)
            return Owner->TryHandleKnown(Packet);
        return Prism::Boundary::QuicAdmissionDisposition::NotHandled;
    }

    /**
     * @brief 批量将连续同连接 QUIC 数据包交给注册表中的既有 owner。
     * @param Registry 弱持有的 QUIC 连接注册表。
     * @param Packets 调用期间有效的 Boundary 数据包视图切片。
     * @return 成功接纳的连续前缀包数。
     */
    [[nodiscard]] inline auto DispatchKnownQuicBatch(
        const std::weak_ptr<Prism::Boundary::QuicRegistry>& Registry,
        const std::span<const Prism::Boundary::BoundaryPacketView> Packets)
        -> std::size_t
    {
        const auto Owner = Registry.lock();
        if (Owner)
            return Owner->TryHandleKnownBatch(Packets);
        return 0U;
    }

    /**
     * @brief 创建 datagram classifier、准入预算和未监听入口。
     * @param Runtime 调用期间有效的启动事务运行时状态。
     * @param 2 当前启动阶段结果；本函数不读取。
     */
    inline auto Build(const RuntimeOwner& Runtime, const GenerationPhase::Result& Phase)
        -> void
    {
        Runtime->DatagramClassifier = std::make_shared<Prism::Boundary::DatagramClassifier>();
        std::size_t QuicCapacity = 16384U;
        if (Phase.Generation)
        {
            const auto MaxConns =
                static_cast<std::size_t>(Phase.Generation->Configuration().Runtime.MaxConnections);
            if (MaxConns > QuicCapacity)
            {
                QuicCapacity = MaxConns;
            }
        }
        auto AdmissionBudget = std::make_shared<Prism::Boundary::QuicBudget>(
            Prism::Boundary::QuicAdmissionBudgetLimits{QuicCapacity});
        Runtime->QuicPacketGateway = std::make_shared<Prism::Boundary::QuicGateway>(
            Prism::Boundary::QuicPacketGatewayOptions{.AdmissionBudget = std::move(AdmissionBudget)});
        Runtime->DatagramListener =
            std::make_unique<Prism::Boundary::DatagramListener>(Runtime->Io.get_executor());
    }

    /**
     * @brief 安装使用当前 QUIC registry 的 datagram dispatcher。
     * @param Runtime 调用期间有效的启动事务运行时状态。
     */
    inline auto Bind(const RuntimeOwner& Runtime)
        -> void
    {
        if (!Runtime->DatagramListener)
        {
            return;
        }
        const auto Registry = std::weak_ptr<Prism::Boundary::QuicRegistry>(Runtime->QuicConnectionRegistry);
        const auto QuicAdmission = [Registry](const Prism::Boundary::BoundaryPacketView& Packet,
                                       const std::shared_ptr<const QuicSnapshot>& Ingress)
        { return DispatchQuicAdmission(Registry, QuicAdmissionRequest{Packet, Ingress}); };
        const auto QuicKnown = [Registry](const Prism::Boundary::BoundaryPacketView& Packet)
        { return DispatchKnownQuic(Registry, Packet); };
        const auto QuicKnownBatch =
            [Registry](const std::span<const Prism::Boundary::BoundaryPacketView> Packets)
        { return DispatchKnownQuicBatch(Registry, Packets); };
        Runtime->BoundaryDispatcher = std::make_shared<Prism::Boundary::DatagramDispatch>(
            Prism::Boundary::DatagramDispatch::Options{.Quic = Runtime->QuicPacketGateway,
                .Datagram = [](Prism::Boundary::BoundaryPacket) {},
                .QuicAdmission = QuicAdmission,
                .QuicKnown = QuicKnown,
                .QuicKnownBatch = QuicKnownBatch});
    }
} // namespace Prism::Application::Startup::DatagramServices
