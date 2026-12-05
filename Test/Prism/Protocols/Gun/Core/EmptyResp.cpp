/**
 * @file EmptyResp.cpp
 * @brief 验证空 gRPC server response 仍写出完整五字节 message prefix。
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
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace
{
    namespace H2 = Prism::Http2;
    namespace Grpc = Prism::Gun::Grpc;

    /** @brief 提供预设客户端输入并记录写入的服务端测试载体。 */
    class ScriptedServerTransmission final : public Prism::IoCarrier
    {
    public:
        ScriptedServerTransmission(ExecutorType Executor, std::vector<std::byte> Input)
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
                Executor(), std::move(Handler), {Count, {Prism::Fault::Code::Eof}});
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

    [[nodiscard]] auto CollectDataPayload(const std::vector<std::byte> &Wire)
        -> std::optional<std::vector<std::byte>>
    {
        std::size_t Offset = 0U;
        if (!Wire.empty() && std::to_integer<char>(Wire.front()) == 'P')
        {
            Offset = 24U;
        }
        std::vector<std::byte> Payload;
        while (Offset < Wire.size())
        {
            if (Wire.size() - Offset < 9U)
            {
                return std::nullopt;
            }
            const auto Length =
                (static_cast<std::size_t>(std::to_integer<std::uint8_t>(Wire[Offset])) << 16U) |
                (static_cast<std::size_t>(std::to_integer<std::uint8_t>(Wire[Offset + 1U])) << 8U) |
                static_cast<std::size_t>(std::to_integer<std::uint8_t>(Wire[Offset + 2U]));
            if (Length > Wire.size() - Offset - 9U)
            {
                return std::nullopt;
            }
            const auto Type = std::to_integer<std::uint8_t>(Wire[Offset + 3U]);
            const auto Flags = std::to_integer<std::uint8_t>(Wire[Offset + 4U]);
            const auto FramePayload = std::span<const std::byte>(Wire).subspan(Offset + 9U, Length);
            if (Type == 0U)
            {
                if ((Flags & 0x08U) != 0U || (Flags & 0x20U) != 0U)
                {
                    return std::nullopt;
                }
                Payload.insert(Payload.end(), FramePayload.begin(), FramePayload.end());
            }
            Offset += 9U + Length;
        }
        return Payload;
    }

    [[nodiscard]] auto CountFrameType(const std::vector<std::byte> &Wire, const std::uint8_t Type)
        -> std::size_t
    {
        std::size_t Count = 0;
        std::size_t Offset = 0U;
        if (!Wire.empty() && std::to_integer<char>(Wire.front()) == 'P')
        {
            Offset = 24U;
        }
        while (Wire.size() - Offset >= 9U)
        {
            const auto Length =
                (static_cast<std::size_t>(std::to_integer<std::uint8_t>(Wire[Offset])) << 16U) |
                (static_cast<std::size_t>(std::to_integer<std::uint8_t>(Wire[Offset + 1U])) << 8U) |
                static_cast<std::size_t>(std::to_integer<std::uint8_t>(Wire[Offset + 2U]));
            if (Length > Wire.size() - Offset - 9U)
            {
                return Count;
            }
            if (std::to_integer<std::uint8_t>(Wire[Offset + 3U]) == Type)
            {
                ++Count;
            }
            Offset += 9U + Length;
        }
        return Count;
    }

    auto RunServer(
        const std::shared_ptr<Prism::Gun::Grpc::Detail::ServerSess> &Server,
        std::optional<Prism::Fault::Failure> &Result,
        std::exception_ptr &Exception)
        -> boost::asio::awaitable<void>
    {
        try
        {
            Result.emplace(co_await Server->Run());
        }
        catch (...)
        {
            Exception = std::current_exception();
        }
    }
}

TEST(GunGrpcContract, EmptyServerResponseWritesFiveBytePrefix)
{
    boost::asio::io_context Io;
    constexpr std::string_view RequestPayload{"empty-response-request"};
    const auto Input = MakeRequestWire(Io, RequestPayload);
    ASSERT_FALSE(Input.empty());

    auto Transport =
        std::make_shared<ScriptedServerTransmission>(Io.get_executor(), Input);
    std::size_t HandlerCalls = 0;
    std::size_t HandledBytes = 0;
    auto Server = std::make_shared<Prism::Gun::Grpc::Detail::ServerSess>(
        Transport, Grpc::Config{},
        [&](std::span<const std::byte> Payload)
        {
            ++HandlerCalls;
            HandledBytes = Payload.size();
            return std::vector<std::byte>{};
        });
    std::optional<Prism::Fault::Failure> Result;
    std::exception_ptr Exception;
    boost::asio::co_spawn(
        Io, RunServer(Server, Result, Exception), boost::asio::detached);
    Io.run();
    if (Exception)
    {
        std::rethrow_exception(Exception);
    }

    ASSERT_TRUE(Result.has_value());
    EXPECT_TRUE(Result->Succeeded());
    EXPECT_EQ(HandlerCalls, 1U);
    EXPECT_EQ(HandledBytes, RequestPayload.size());
    const auto Data = CollectDataPayload(Transport->Written());
    ASSERT_TRUE(Data.has_value());
    ASSERT_EQ(Data->size(), 5U);
    for (const auto Byte : *Data)
    {
        EXPECT_EQ(Byte, std::byte{0});
    }
    EXPECT_GT(CountFrameType(Transport->Written(), 1U), 0U);
}
