/** @file AdmitOwner.cpp @brief 已接受套接字的监听准入事务实现。 */
#include <Prism/Runtime/AdmitOwner.hpp>
#include <Prism/Foundation/Executor/IoCtxOwner.hpp>

#include <boost/system/error_code.hpp>

#include <memory>
#include <optional>
#include <system_error>
#include <utility>

namespace Prism::Runtime::Detail
{
    auto AdmitOwner::Prepare(Net::ip::tcp::socket Socket, const Dependencies& Input) noexcept
        -> std::optional<PreparedListenerAdmission>
    {
        std::optional<WorkerSelection> Selection;
        try
        {
            Selection = SelectWorker(Socket, Input);
        }
        catch (...)
        {
            CloseSocket(Socket);
            return {};
        }
        if (!Selection)
        {
            CloseSocket(Socket);
            return {};
        }

        std::shared_ptr<Prism::Executor::CloseStore> AdmissionStorage;
        try
        {
            AdmissionStorage = Prism::Executor::IoCtxOwner::Storage(Selection->Executor);
        }
        catch (...)
        {
            CloseSocket(Socket);
            return {};
        }

        if (!ConnGate::TryAcquire(Input.ConnectionQuota))
        {
            CloseSocket(Socket);
            return {};
        }

        ConnGate::Reservation AcquiredSlot(Input.ConnectionQuota, std::move(AdmissionStorage),
                                                         std::move(Selection->Receipt));
        std::shared_ptr<ConnGate::Reservation> ConnectionSlot;
        try
        {
            ConnectionSlot = std::make_shared<ConnGate::Reservation>(std::move(AcquiredSlot));
            ConnectionSlot->AdoptGenerationUse(std::move(Selection->GenerationUse));
        }
        catch (...)
        {
            CloseSocket(Socket);
            return {};
        }

        std::shared_ptr<ConnDrain> RejectionDrain;
        Prism::SharedIoCarrier Transport;
        try
        {
            auto Transferred =
                Prism::Network::Tcp::MoveAcceptedSocket(std::move(Socket), std::move(Selection->Executor));
            if (!Transferred)
            {
                return {};
            }

            boost::system::error_code NoDelayError;
            Transferred->set_option(Net::ip::tcp::no_delay(true), NoDelayError);
            if (NoDelayError)
            {
                CloseSocket(*Transferred);
                return {};
            }

            Transport = Prism::Transport::MakeReliable(std::move(*Transferred));
            if (!Transport)
            {
                return {};
            }

            ConnectionSlot->AdoptTransport(Transport);
            ConnectionSlot->RetainOnDrop();
            RejectionDrain = ConnDrain::Make({Transport, ConnectionSlot, {}, {}});

            return PreparedListenerAdmission{std::move(Transport),      std::move(ConnectionSlot),
                                             std::move(RejectionDrain), std::move(Selection->Peer),
                                             Selection->Worker,         std::move(Selection->GenerationPin)};
        }
        catch (...)
        {
            if (RejectionDrain)
            {
                ConnectionSlot->ReleaseTransport();
                RejectionDrain->Start();
            }
            else if (Transport)
            {
                ConnectionSlot->AdoptTransport(Transport);
                ConnectionSlot->RetainOnDrop();
                ConnectionSlot->RequestRetirement();
            }
            else
            {
                CloseSocket(Socket);
                ConnectionSlot->Release();
            }
            return {};
        }
    }

    auto AdmitOwner::SelectWorker(const Net::ip::tcp::socket& Socket, const Dependencies& Input)
        -> std::optional<WorkerSelection>
    {
        WorkerSelection Selection;
        Selection.Peer = "unknown";
        boost::system::error_code EndpointError;
        const auto Remote = Socket.remote_endpoint(EndpointError);
        if (!EndpointError)
            Selection.Peer = Remote.address().to_string();
        const auto Index = Input.Balancer.Select();
        Selection.Worker = Prism::WorkerId{static_cast<std::uint64_t>(Index + 1U)};
        Selection.Executor = Input.ListenerExecutor;
        if (!Input.Publication)
        {
            return {};
        }
        Selection.GenerationPin = Input.Publication->Current();
        if (!Selection.GenerationPin || !Selection.GenerationPin->Id())
        {
            return {};
        }
        if (Input.AcquireGenerationUse && *Input.AcquireGenerationUse)
        {
            auto Lease = (*Input.AcquireGenerationUse)(Selection.GenerationPin);
            if (!Lease || !*Lease)
                return {};
            Selection.GenerationUse = std::move(*Lease);
        }
        if (!Input.Workers)
        {
            return Selection;
        }
        auto* WorkerValue = Input.Workers->Find(Selection.Worker);
        if (!WorkerValue)
        {
            return {};
        }
        Selection.Receipt = WorkerValue->TryReserveAdmission(Selection.GenerationPin->Id());
        if (!Selection.Receipt || Selection.Receipt->Id() != Selection.Worker ||
            Selection.Receipt->Generation() != Selection.GenerationPin->Id())
        {
            return {};
        }
        Selection.Executor = WorkerValue->Executor();
        return Selection;
    }

    auto AdmitOwner::CloseSocket(Net::ip::tcp::socket& Socket) noexcept
        -> void
    {
        boost::system::error_code Error;
        Socket.close(Error);
    }

}
