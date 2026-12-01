/** @file Writer.hpp @brief XUDP 唯一完整回包 writer 与拥有值 completion。 */
#pragma once

#include <Prism/Contract/Io/PacketTransferResult.hpp>
#include <Prism/Lifecycle/DrainBarrier.hpp>
#include <Prism/Lifecycle/Task/Registry.hpp>
#include <Prism/Protocols/Vless/Xudp/VlessXudp.hpp>
#include <Prism/Transport/RelaySession.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/container/static_vector.hpp>

#include <cstddef>
#include <deque>
#include <memory>
#include <span>
#include <vector>

namespace Prism::Vless::Xudp
{
    struct RunFailureState final
    {
        Prism::Fault::Failure First{};
        auto Record(Prism::Fault::Failure Failure) noexcept -> void;
    };

    [[nodiscard]] auto MakeRunFailureHandler(
        const std::shared_ptr<RunFailureState> &State)
        -> Prism::Lifecycle::TaskRegistry::FailureHandler;

    struct WritePacket final
    {
        std::vector<std::byte> Wire;
        std::size_t PayloadSize{0};
    };
    using WriteResult = Prism::Contract::Io::PacketTransferResult;

    /** @brief 串行写入拥有型 XUDP wire，并等待真实完成后交付 packet 结果。 */
    class Writer final : public std::enable_shared_from_this<Writer>
    {
        struct Entry;

    public:
        Writer(
            Prism::SharedTransmission Inbound,
            std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks,
            std::shared_ptr<RunFailureState> Failure);

        auto BindIdentity(Prism::Lifecycle::TaskIdentity Identity) -> void;

        /** @brief 根会话保活借用，调用前后均无在途写。 */
        auto BindBorrowed(Prism::Transport::RelaySession* Session) noexcept -> void;

        /** @brief writer 拥有完整 wire；producer 取消仍等待真实完成，根关闭会唤醒 queued/active producers。 */
        [[nodiscard]] auto Send(WritePacket Packet) -> Net::awaitable<WriteResult>;

        /** @brief 封止新的直接写预约；已接纳的写仍需真实退栈。 */
        auto Seal() noexcept -> void;
        /** @brief 借用直接写退栈屏障；最终关闭仍归 writer。 */
        [[nodiscard]] auto DirectActivity() const noexcept -> std::shared_ptr<Prism::Lifecycle::DrainBarrier>;
        auto Close() noexcept -> void;

    private:
        static auto Complete(const std::shared_ptr<Entry>& Item, WriteResult Result) noexcept -> void;
        static auto Pump(std::shared_ptr<Writer> Owner) -> Net::awaitable<void>;
        [[nodiscard]] static auto WriteDirect(std::shared_ptr<Writer> Owner, WritePacket Packet)
            -> Net::awaitable<WriteResult>;
        [[nodiscard]] auto SelectBatch() -> std::vector<std::byte>;
        auto AdvanceBatch(std::size_t Bytes, bool Failed, bool Closing) noexcept -> void;
        auto FailBatch(Prism::Fault::Failure Failure) noexcept -> void;
        auto WriteBatch() -> Net::awaitable<void>;
        auto StartPump() -> void;
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer) -> Net::awaitable<Prism::IoResult>;

        Prism::SharedTransmission Inbound_;
        Prism::Transport::RelaySession* Borrowed_{nullptr};
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks_;
        std::shared_ptr<RunFailureState> Failure_;
        std::shared_ptr<Prism::Lifecycle::DrainBarrier> DirectWrites_;
        boost::asio::experimental::channel<void(boost::system::error_code)> DirectFinished_;
        Prism::Lifecycle::TaskIdentity Identity_;
        std::deque<std::shared_ptr<Entry>> Queue_;
        boost::container::static_vector<std::shared_ptr<Entry>, 16U> Active_;
        bool Closed_{false};
        bool Running_{false};
        bool DirectActive_{false};
        bool PumpRunning_{false};
        bool PumpWaitDirect_{false};
    };
} // namespace Prism::Vless::Xudp
