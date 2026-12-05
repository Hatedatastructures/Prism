/** @file IoInstall.cpp @brief 会话实际载体所有权移交实现。 */
#include <Prism/Runtime/Session/IoInstall.hpp>

#include <memory>
#include <utility>

namespace
{
    /**
     * @brief 优先采用活动能力的执行域，其次采用载体的执行域。
     * @param Activity 可选的载体活动能力。
     * @param Carrier 可选的载体。
     * @return 选中的执行域；两者均为空时返回空执行域。
     */
    [[nodiscard]] auto
    SelectProtocolExecutor(const std::shared_ptr<Prism::Contract::CarrAct>& Activity,
                           const Prism::SharedIoCarrier& Carrier)
        -> boost::asio::any_io_executor
    {
        if (Activity)
        {
            return Activity->Executor();
        }
        if (Carrier)
        {
            return Carrier->Executor();
        }
        return {};
    }
} // namespace

namespace Prism::Runtime
{
    auto IoInstall::AcceptedDataPlane(ActTrans& Active,
                                                       Prism::Contract::ProtocolDataPlane& DataPlane)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (auto* Stream = DataPlane.Stream())
        {
            return Inbound(Active, Stream->Transport);
        }
        if (auto* Datagram = DataPlane.Datagram())
        {
            return InstallDatagram(Active, *Datagram);
        }
        if (auto* Mux = DataPlane.Mux())
        {
            return InstallMux(Active, *Mux);
        }
        return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
    }

    auto IoInstall::Inbound(ActTrans& Active, Prism::SharedIoCarrier& Carrier)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Carrier)
            return {};
        auto Domain = CreateDomain(Carrier);
        if (!Domain)
            return std::unexpected(Domain.error());
        auto Installed = Active.StoreInbound(std::move(Carrier), *Domain);
        if (!Installed)
            return std::unexpected(Installed.error());
        Carrier = std::move(*Installed);
        return {};
    }

    auto IoInstall::Outbound(ActTrans& Active, Prism::SharedIoCarrier& Carrier)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Carrier)
            return {};
        auto Domain = CreateDomain(Carrier);
        if (!Domain)
            return std::unexpected(Domain.error());
        auto Installed = Active.StoreOutbound(std::move(Carrier), *Domain);
        if (!Installed)
            return std::unexpected(Installed.error());
        Carrier = std::move(*Installed);
        return {};
    }

    auto IoInstall::CreateProtocolDomain(
        std::shared_ptr<Prism::Contract::CarrAct> Activity, const Prism::SharedIoCarrier& Carrier)
        -> std::expected<CarrDomain, Prism::Fault::Failure>
    {
        const auto Executor = SelectProtocolExecutor(Activity, Carrier);
        auto Domain = CarrDomain::Create(Executor, Activity);
        if (Domain)
            return Domain;
        if (Carrier)
        {
            auto HoldingDomain = CarrDomain::Create(Carrier->Executor(), {});
            if (HoldingDomain)
                return HoldingDomain;
        }
        return std::unexpected(Domain.error());
    }

    auto IoInstall::InstallDatagram(ActTrans& Active,
                                                     Prism::Contract::DatagramDataPlane& Datagram)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Datagram.Session)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
        }
        auto Domain = CreateProtocolDomain(Datagram.Session->Activity(), Datagram.Transport);
        if (!Domain)
            return std::unexpected(Domain.error());
        auto Installed = Active.StoreDatagram(std::move(Datagram.Session), *Domain);
        if (!Installed)
            return std::unexpected(Installed.error());
        Datagram.Session = std::move(*Installed);
        return {};
    }

    auto IoInstall::InstallMux(ActTrans& Active,
                                                Prism::Contract::MuxRootDataPlane& Mux)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Mux.Session)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
        }
        auto Domain = CreateProtocolDomain(Mux.Session->Activity(), Mux.Transport);
        if (!Domain)
            return std::unexpected(Domain.error());
        auto Installed = Active.StoreMux(std::move(Mux.Session), *Domain);
        if (!Installed)
            return std::unexpected(Installed.error());
        Mux.Session = std::move(*Installed);
        return {};
    }

    auto IoInstall::CreateDomain(const Prism::SharedIoCarrier& Carrier)
        -> std::expected<CarrDomain, Prism::Fault::Failure>
    {
        const auto Activity = Carrier->Activity();
        auto Domain = CarrDomain::Create(
            [&]() -> boost::asio::any_io_executor
            {
                if (Activity)
                {
                    return Activity->Executor();
                }
                return Carrier->Executor();
            }(),
            Activity);
        if (Domain)
            return Domain;
        auto HoldingDomain = CarrDomain::Create(Carrier->Executor(), {});
        if (HoldingDomain)
            return HoldingDomain;
        return std::unexpected(Domain.error());
    }
}
