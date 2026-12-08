/** @file AdmissionOwner.cpp @brief 已接受套接字的监听准入事务实现。 */
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Runtime/Control/AdmissionOwner.hpp>

#include <boost/system/error_code.hpp>

#include <array>
#include <charconv>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>

namespace Prism::Runtime::Detail
{
    namespace
    {
        [[nodiscard]] auto FormatAddressFast(const Net::ip::address& Address)
            -> std::string
        {
            if (Address.is_v4())
            {
                const auto Bytes = Address.to_v4().to_bytes();
                std::array<char, 16> Buffer{};
                auto* Ptr = Buffer.data();
                auto* const End = Buffer.data() + Buffer.size();
                for (std::size_t Index = 0; Index < 4U; ++Index)
                {
                    if (Index != 0U)
                        *Ptr++ = '.';
                    const auto [Next, Ec] = std::to_chars(Ptr, End, Bytes[Index]);
                    if (Ec != std::errc{})
                        return Address.to_string();
                    Ptr = Next;
                }
                return std::string(Buffer.data(), static_cast<std::size_t>(Ptr - Buffer.data()));
            }
            return Address.to_string();
        }
    } // namespace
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
            AdmissionStorage = Prism::Executor::IoContextOwner::Storage(Selection->Executor);
        }
        catch (...)
        {
            CloseSocket(Socket);
            return {};
        }

        if (!ConnectionGate::TryAcquire(Input.ConnectionQuota))
        {
            CloseSocket(Socket);
            return {};
        }

        ConnectionGate::Reservation AcquiredSlot(Input.ConnectionQuota, std::move(AdmissionStorage),
            std::move(Selection->Receipt));
        std::shared_ptr<ConnectionGate::Reservation> ConnectionSlot;
        try
        {
            ConnectionSlot = std::make_shared<ConnectionGate::Reservation>(std::move(AcquiredSlot));
            ConnectionSlot->AdoptGenerationUse(std::move(Selection->GenerationUse));
        }
        catch (...)
        {
            CloseSocket(Socket);
            return {};
        }

        std::shared_ptr<ConnectionDrain> RejectionDrain;
        Prism::SharedIoTransport Transport;
        try
        {
            std::optional<Net::ip::tcp::socket> DirectSocket;
            if (Socket.get_executor() == Selection->Executor)
            {
                DirectSocket.emplace(std::move(Socket));
            }
            else
            {
                auto Transferred = Prism::Network::Tcp::MoveAcceptedSocket(std::move(Socket),
                    std::move(Selection->Executor));
                if (!Transferred)
                {
                    return {};
                }
                DirectSocket.emplace(std::move(*Transferred));
            }

            boost::system::error_code NoDelayError;
            DirectSocket->set_option(Net::ip::tcp::no_delay(true), NoDelayError);
            if (NoDelayError)
            {
                CloseSocket(*DirectSocket);
                return {};
            }

            Transport = Prism::Transport::MakeReliable(std::move(*DirectSocket));
            if (!Transport)
            {
                return {};
            }

            ConnectionSlot->AdoptTransport(Transport);
            ConnectionSlot->RetainOnDrop();
            RejectionDrain = ConnectionDrain::Make({Transport, ConnectionSlot, {}, {}});

            return PreparedListenerAdmission{std::move(Transport), std::move(ConnectionSlot),
                std::move(RejectionDrain), std::move(Selection->Peer), Selection->Worker,
                std::move(Selection->GenerationPin)};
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
            Selection.Peer = FormatAddressFast(Remote.address());
        if (Input.PreselectedWorker && Input.Workers && Input.Workers->Find(Input.PreselectedWorker))
        {
            Selection.Worker = Input.PreselectedWorker;
        }
        else
        {
            auto Index = Input.Balancer.Select();
            if (Input.Workers && Input.Workers->Size() > 1U)
            {
                const auto Count = Input.Workers->Size();
                const auto AltIndex = (Index + 1U + (Count / 2U)) % Count;
                const auto* First =
                    Input.Workers->Find(Prism::WorkerId{static_cast<std::uint64_t>(Index + 1U)});
                const auto* Second =
                    Input.Workers->Find(Prism::WorkerId{static_cast<std::uint64_t>(AltIndex + 1U)});
                if (First && Second && Second->IsAccepting() &&
                    (!First->IsAccepting() || Second->ActiveLoad() < First->ActiveLoad()))
                {
                    Index = AltIndex;
                }
            }
            Selection.Worker = Prism::WorkerId{static_cast<std::uint64_t>(Index + 1U)};
        }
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

} // namespace Prism::Runtime::Detail
