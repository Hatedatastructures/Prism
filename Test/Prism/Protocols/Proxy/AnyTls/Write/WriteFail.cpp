/** @file WriteFail.cpp @brief AnyTLS 帧写入失败与排空的首因回归。 */
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Write/Framing.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    constexpr std::string_view Payload{"A4-FIRST-PAYLOAD"};

    /** @brief 向测试写入注入指定原生错误的载体。 */
    class NativeWriteFailureTransmission final : public Prism::IoTransport
    {
    public:
        NativeWriteFailureTransmission(Net::any_io_executor Executor, std::error_code Native)
            : Prism::IoTransport(Executor), Executor_(std::move(Executor)), Native_(Native)
        {
        }

        auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), Prism::IoResult{});
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler),
                Prism::IoResult{0U, Prism::Fault::FromNative(Native_)});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), Prism::IoResult{});
        }

        auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        Net::any_io_executor Executor_;
        std::error_code Native_;
    };

    /** @brief 保存原生写入失败场景的载体和任务。 */
    struct NativeWriterScenario final
    {
        explicit NativeWriterScenario(Net::any_io_executor Executor)
            : Native(std::make_error_code(std::errc::connection_reset)),
              Stream(std::make_shared<NativeWriteFailureTransmission>(std::move(Executor), Native)),
              Tasks(std::make_shared<Prism::Lifecycle::TaskRegistry>(Stream->Executor())),
              Writer(std::make_shared<Prism::Anytls::Detail::FrameWrite>(Stream, Tasks))
        {
        }

        std::error_code Native;
        std::shared_ptr<NativeWriteFailureTransmission> Stream;
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks;
        std::shared_ptr<Prism::Anytls::Detail::FrameWrite> Writer;
        Prism::Anytls::Detail::WriteResult Write;
        bool TasksDrained{false}, CarrierDrained{false}, CloseDelivered{false};
        std::exception_ptr Exception;
    };

    auto RunNativeWriterFailure(std::shared_ptr<NativeWriterScenario> State)
        -> Net::awaitable<void>
    {
        const auto Data = std::as_bytes(std::span(Payload));
        State->Write = co_await State->Writer->Send(
            {Prism::Anytls::Command::Push, 1, std::vector<std::byte>(Data.begin(), Data.end())});
        State->TasksDrained = bool(co_await State->Tasks->Drain());
        State->CloseDelivered = bool(State->Stream->Close());
        const auto Activity = State->Stream->Activity();
        Activity->Seal();
        State->CarrierDrained = bool(co_await Activity->Drain());
    }

    /** @brief 模拟帧部分写入和失败的测试载体。 */
    class PartialWriteFailureCarrier final : public Prism::IoTransport
    {
    public:
        explicit PartialWriteFailureCarrier(Net::any_io_executor Executor)
            : IoTransport(Executor), Started(Executor, 1)
        {
        }

        auto Complete(bool CompleteFrame)
            -> void
        {
            auto Count = PendingBytes_.size();
            if (!CompleteFrame && !PendingBytes_.empty())
            {
                --Count;
            }
            Delivered.assign(PendingBytes_.begin(), PendingBytes_.begin() + Count);
            PostResult(Executor(), std::move(Pending_), {Count, Prism::Fault::FromNative(Native)});
        }

        const std::error_code Native{std::make_error_code(std::errc::connection_reset)};
        Net::experimental::channel<void(boost::system::error_code)> Started;
        std::vector<std::byte> Delivered;

    private:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::NotSupported}});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            PendingBytes_.assign(Buffer.begin(), Buffer.end());
            Pending_ = std::move(Handler);
            (void)Started.try_send(boost::system::error_code{});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

        Completion Pending_;
        std::vector<std::byte> PendingBytes_;
    };

    /** @brief 保存部分写入失败场景的载体与任务。 */
    struct PartialWriteFailureScenario final
    {
        using ControlResult = std::expected<void, Prism::Fault::Failure>;

        explicit PartialWriteFailureScenario(Net::any_io_executor Executor)
            : Tasks(std::make_shared<Prism::Lifecycle::TaskRegistry>(Executor)),
              Carrier(std::make_shared<PartialWriteFailureCarrier>(Tasks->Executor())),
              Writer(std::make_shared<Prism::Anytls::Detail::FrameWrite>(Carrier, Tasks)),
              Done(Tasks->Executor(), 2)
        {
        }

        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks;
        std::shared_ptr<PartialWriteFailureCarrier> Carrier;
        std::shared_ptr<Prism::Anytls::Detail::FrameWrite> Writer;
        Net::experimental::channel<void(boost::system::error_code)> Done;
        std::optional<ControlResult> Flush;
        std::optional<Prism::Anytls::Detail::WriteResult> Fin;
        std::exception_ptr Exception;
    };

    auto RunPartialWriteFailure(std::shared_ptr<PartialWriteFailureScenario> State, bool CompleteFrame)
        -> Net::awaitable<void>
    {
        const std::array PayloadBytes{std::byte{0x31}, std::byte{0x32}};
        const auto Accepted =
            co_await State->Writer->QueueWindow({Prism::Anytls::Command::Push, 1U, PayloadBytes}, false);
        EXPECT_EQ(Accepted.PayloadBytes, PayloadBytes.size());
        Net::co_spawn(State->Tasks->Executor(), State->Writer->Flush(),
            [State](std::exception_ptr Error, PartialWriteFailureScenario::ControlResult Value)
            {
                if (Error && !State->Exception)
                    State->Exception = Error;
                State->Flush = std::move(Value);
                (void)State->Done.try_send(boost::system::error_code{});
            });
        co_await State->Carrier->Started.async_receive(Net::use_awaitable);
        Net::co_spawn(State->Tasks->Executor(), State->Writer->Send({Prism::Anytls::Command::Fin, 1U}),
            [State](std::exception_ptr Error, Prism::Anytls::Detail::WriteResult Value)
            {
                if (Error && !State->Exception)
                    State->Exception = Error;
                State->Fin = Value;
                (void)State->Done.try_send(boost::system::error_code{});
            });
        co_await Net::post(State->Tasks->Executor(), Net::use_awaitable);
        EXPECT_FALSE(State->Flush);
        EXPECT_FALSE(State->Fin);
        State->Carrier->Complete(CompleteFrame);
        co_await State->Done.async_receive(Net::use_awaitable);
        co_await State->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(State->Exception);
        EXPECT_TRUE(State->Flush);
        if (State->Flush && CompleteFrame)
            EXPECT_TRUE(*State->Flush);
        else if (State->Flush)
        {
            EXPECT_FALSE(*State->Flush);
            if (!*State->Flush)
            {
                EXPECT_EQ(State->Flush->error().Code, Prism::Fault::Code::ConnectionReset);
                EXPECT_EQ(State->Flush->error().Native, State->Carrier->Native);
            }
        }
        EXPECT_TRUE(State->Fin);
        if (State->Fin)
        {
            EXPECT_EQ(State->Fin->PayloadBytes, 0U);
            EXPECT_EQ(State->Fin->Failure.Code, Prism::Fault::Code::ConnectionReset);
            EXPECT_EQ(State->Fin->Failure.Native, State->Carrier->Native);
        }
        const auto FullWire = Prism::Anytls::Encode({Prism::Anytls::Command::Push, 1U,
            std::vector<std::byte>(PayloadBytes.begin(), PayloadBytes.end())});
        auto ExpectedDelivered = FullWire.size();
        if (!CompleteFrame)
        {
            --ExpectedDelivered;
        }
        EXPECT_EQ(State->Carrier->Delivered.size(), ExpectedDelivered);
        if (State->Carrier->Delivered.size() <= FullWire.size())
            EXPECT_TRUE(std::equal(State->Carrier->Delivered.begin(), State->Carrier->Delivered.end(),
                FullWire.begin()));
        const auto Closed = State->Writer->Close();
        EXPECT_FALSE(Closed);
        if (!Closed)
            EXPECT_EQ(Closed.error().Native, State->Carrier->Native);
        EXPECT_TRUE(co_await State->Tasks->Drain());
        EXPECT_EQ(State->Tasks->Stats().Active, 0U);
        const auto Activity = State->Carrier->Activity();
        Activity->Seal();
        EXPECT_TRUE(co_await Activity->Drain());
        EXPECT_TRUE(Activity->IsRetired());
    }

    auto CheckPartialWriteFailure(bool CompleteFrame)
        -> void
    {
        Net::io_context Io;
        auto State = std::make_shared<PartialWriteFailureScenario>(Io.get_executor());
        Net::co_spawn(Io, RunPartialWriteFailure(State, CompleteFrame),
            [State](std::exception_ptr Error)
            {
                if (Error && !State->Exception)
                    State->Exception = Error;
            });
        Io.run();
        EXPECT_FALSE(State->Exception);
    }
} // namespace

TEST(AnytlsSessionOwner, FrameWriterPreservesNativeWriteFailureThroughDrain)
{
    Net::io_context Io;
    auto State = std::make_shared<NativeWriterScenario>(Io.get_executor());
    Net::co_spawn(Io, RunNativeWriterFailure(State),
        [State](std::exception_ptr Failure) { State->Exception = std::move(Failure); });
    Io.run();

    ASSERT_FALSE(State->Exception);
    EXPECT_EQ(State->Write.Failure.Native, State->Native);
    EXPECT_EQ(State->Write.Failure.Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(State->Write.PayloadBytes, 0U);
    EXPECT_TRUE(State->TasksDrained);
    EXPECT_TRUE(State->CloseDelivered);
    EXPECT_TRUE(State->CarrierDrained);
}

TEST(AnytlsSessionOwner, DeliveredFramePrecedesNativeWriteFailure)
{
    CheckPartialWriteFailure(true);
}

TEST(AnytlsSessionOwner, PartialFramePreservesNativeWriteFailure)
{
    CheckPartialWriteFailure(false);
}
