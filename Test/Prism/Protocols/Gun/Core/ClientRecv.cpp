/**
 * @file ClientRecv.cpp
 * @brief 验证多消息 client response 在 ownership 移动后仍按 wire 顺序拼接。
 */

#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Gun/Detail/GrpcSess.hpp>
#include <Prism/Protocols/Gun/GrpcStream.hpp>
#include <Prism/Protocols/Http2/Session.hpp>
#include <Prism/Protocols/Http2/Types.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{
    namespace H2 = Prism::Http2;
    namespace Grpc = Prism::Gun::Grpc;

    /** @brief 提供预设服务端输入并记录写入的客户端测试载体。 */
    class ScriptedClientTransmission final : public Prism::IoCarrier
    {
    public:
        ScriptedClientTransmission(ExecutorType Executor, std::vector<std::byte> Input)
            : IoCarrier(std::move(Executor)), Input_(std::move(Input))
        {
        }

        [[nodiscard]] auto Written() const noexcept
            -> const std::vector<std::byte> &
        {
            return Written_;
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_;
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (ReadDelivered_)
            {
                Prism::IoCarrier::PostResult(
                    Executor(), std::move(Handler), {0, {Prism::Fault::Code::Eof}});
                return;
            }
            ReadDelivered_ = true;
            const auto Count = (std::min)(Buffer.size(), Input_.size());
            std::copy_n(Input_.begin(), Count, Buffer.begin());
            Prism::IoCarrier::PostResult(
                Executor(), std::move(Handler), {Count, {}});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Written_.insert(Written_.end(), Buffer.begin(), Buffer.end());
            Prism::IoCarrier::PostResult(
                Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        std::vector<std::byte> Input_;
        std::vector<std::byte> Written_;
        bool ReadDelivered_{false};
        bool Closed_{false};
    };

    [[nodiscard]] auto MakeRequestWire(
        boost::asio::io_context &IoContext,
        const std::string_view Payload)
        -> std::vector<std::byte>
    {
        H2::Session Client(IoContext.get_executor(), false);
        const std::array<H2::SettingsEntry, 1> Settings{{
            {H2::SettingsMaxConcurrentStreams, 10}}};
        Client.SendSettings(Settings);
        const auto Stream = Client.OpenStream(
            Grpc::MakeRequestHeaders("/GunService/Tun", "gun"), false);
        if (!Stream)
        {
            return {};
        }
        const auto PayloadBytes = std::span<const std::byte>(
            reinterpret_cast<const std::byte *>(Payload.data()), Payload.size());
        const auto Message = Grpc::EncodeMessage(PayloadBytes);
        if (Client.SubmitData(*Stream, std::span<const std::byte>(Message), true) !=
            H2::SubmitDataStatus::Accepted)
        {
            return {};
        }
        std::vector<std::byte> Wire;
        if (!Client.Collect(Wire))
        {
            return {};
        }
        return Wire;
    }

    [[nodiscard]] auto MakeTwoMessageResponseWire(
        boost::asio::io_context &IoContext,
        const std::string_view First,
        const std::string_view Second)
        -> std::vector<std::byte>
    {
        H2::Session Server(IoContext.get_executor(), true);
        const auto Request = MakeRequestWire(IoContext, "request");
        std::error_code Error;
        if (!Server.Feed(std::span<const std::byte>(Request), Error) || Error)
        {
            return {};
        }
        Server.SendSettings();
        if (!Server.SubmitHeaders(
                1, {{":status", "200"}, {"content-type", "application/grpc"}}, false))
        {
            return {};
        }
        const auto FirstMessage = Grpc::EncodeMessage(std::span<const std::byte>(
            reinterpret_cast<const std::byte *>(First.data()), First.size()));
        const auto SecondMessage = Grpc::EncodeMessage(std::span<const std::byte>(
            reinterpret_cast<const std::byte *>(Second.data()), Second.size()));
        std::vector<std::byte> Messages = FirstMessage;
        Messages.insert(Messages.end(), SecondMessage.begin(), SecondMessage.end());
        if (Server.SubmitData(1, std::span<const std::byte>(Messages), false) !=
                H2::SubmitDataStatus::Accepted ||
            !Server.SubmitHeaders(1, Grpc::MakeResponseTrailers(0), true))
        {
            return {};
        }
        std::vector<std::byte> Wire;
        if (!Server.Collect(Wire))
        {
            return {};
        }
        return Wire;
    }

    /** @brief 保存客户端运行测试的会话、结果和异常。 */
    struct ClientRunState final
    {
        std::shared_ptr<Prism::Gun::Grpc::Detail::ClientSess> Client;
        std::string Payload;
        std::optional<Prism::Gun::Grpc::ClientOutcome> Result;
        std::exception_ptr Exception;
    };

    auto CaptureClientRun(std::shared_ptr<ClientRunState> State)
        -> boost::asio::awaitable<void>
    {
        try
        {
            State->Result.emplace(co_await State->Client->Run(std::span<const std::byte>(
                reinterpret_cast<const std::byte *>(State->Payload.data()),
                State->Payload.size())));
        }
        catch (...)
        {
            State->Exception = std::current_exception();
        }
    }
}

TEST(GunGrpcContract, ClientPreservesMultipleResponseMessagesInOrder)
{
    boost::asio::io_context Io;
    constexpr std::string_view First{"first-response-message"};
    constexpr std::string_view Second{"second-response-message"};
    const auto ResponseWire = MakeTwoMessageResponseWire(Io, First, Second);
    ASSERT_FALSE(ResponseWire.empty());

    auto Transport =
        std::make_shared<ScriptedClientTransmission>(Io.get_executor(), ResponseWire);
    auto Client = std::make_shared<Prism::Gun::Grpc::Detail::ClientSess>(
        Transport, Grpc::Config{});
    auto State = std::make_shared<ClientRunState>(
        ClientRunState{Client, "request", std::nullopt, {}});
    boost::asio::co_spawn(
        Io, CaptureClientRun(State), boost::asio::detached);
    Io.run();
    if (State->Exception)
    {
        std::rethrow_exception(State->Exception);
    }

    ASSERT_TRUE(State->Result.has_value());
    EXPECT_TRUE(State->Result->Terminal.Succeeded());
    ASSERT_TRUE(State->Result->Response.has_value());
    EXPECT_EQ(State->Result->Response->GrpcStatus, 0U);
    std::string Expected;
    Expected.append(First);
    Expected.append(Second);
    ASSERT_EQ(State->Result->Response->Payload.size(), Expected.size());
    EXPECT_EQ(std::string_view(
        reinterpret_cast<const char *>(State->Result->Response->Payload.data()),
        State->Result->Response->Payload.size()),
        Expected);
    EXPECT_FALSE(Transport->IsOpen());
}
