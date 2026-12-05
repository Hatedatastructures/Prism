/** @file DataWrite.cpp @brief TrustTunnel HTTP/2 DATA 写泵批次装配测试。 */

#include <Prism/Protocols/Http2/Detail/WirePump.hpp>
#include <Prism/Protocols/Http2/Session.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/Http2/Http2Accept.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/Http2/ClientDrv.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/Http2/ReadStep.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Transport/IoAdapter.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace H2 = Prism::Http2;
    namespace Detail = Prism::Trusttunnel::Detail;

    constexpr std::size_t PayloadBytes = 64U * 1024U - 1U;
    /** @brief 保存模拟载体写入的 wire 字节、次数和通知。 */
    struct WireCapture final
    {
        explicit WireCapture(Net::any_io_executor Executor) : Written(std::move(Executor), 1)
        {
        }

        Net::experimental::channel<void(boost::system::error_code)> Written;
        std::vector<std::byte> Bytes;
        std::size_t Calls{0};
    };
    /** @brief 保存解析出的 DATA 帧数、字节数和有效性。 */
    struct DataFrameStats final
    {
        std::size_t Frames{0};
        std::size_t Bytes{0};
        bool Valid{true};
    };

    template <class Awaitable>
    auto RunCoro(Net::io_context& IoContext, Awaitable Operation)
        -> void
    {
        IoContext.restart();
        std::exception_ptr Exception;
        Net::co_spawn(IoContext, std::move(Operation),
                      [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        IoContext.run();
        if (Exception)
            std::rethrow_exception(Exception);
    }

    /** @brief 捕获写入次数与字节，并异步交付成功结果的测试载体。 */
    class CapturingCarrier final : public Prism::IoCarrier
    {
    public:
        CapturingCarrier(Net::any_io_executor Executor, std::shared_ptr<WireCapture> Capture)
            : Prism::IoCarrier(Executor), Executor_(std::move(Executor)), Capture_(std::move(Capture))
        {
        }

        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler),
                                         Prism::IoResult{0, {Prism::Fault::Code::Eof}});
        }

        auto StartWrite(std::span<const std::byte> Data, Completion Handler)
            -> void override
        {
            ++Capture_->Calls;
            Capture_->Bytes.insert(Capture_->Bytes.end(), Data.begin(), Data.end());
            (void)Capture_->Written.try_send(boost::system::error_code{});
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), Prism::IoResult{Data.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), Prism::IoResult{0, {}});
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

    private:
        Net::any_io_executor Executor_;
        std::shared_ptr<WireCapture> Capture_;
    };

    [[nodiscard]] auto MakePump(Net::any_io_executor Executor, const std::shared_ptr<H2::Session>& Session,
                                const std::shared_ptr<WireCapture>& Capture)
        -> std::shared_ptr<Prism::Http2::Detail::WirePump>
    {
        auto Carrier = std::make_shared<CapturingCarrier>(Executor, Capture);
        return std::make_shared<Prism::Http2::Detail::WirePump>(
            std::make_shared<Prism::Transport::IoAdapter>(std::move(Carrier)), Session,
            Prism::Http2::Detail::WirePump::FailureCallback{});
    }

    [[nodiscard]] auto CountDataFrames(const std::span<const std::byte> Wire)
        -> DataFrameStats
    {
        DataFrameStats Result;
        std::size_t Offset = 0;
        while (Offset < Wire.size())
        {
            if (Wire.size() - Offset < 9U)
            {
                Result.Valid = false;
                break;
            }
            const auto Length =
                (static_cast<std::size_t>(std::to_integer<std::uint8_t>(Wire[Offset])) << 16U) |
                (static_cast<std::size_t>(std::to_integer<std::uint8_t>(Wire[Offset + 1U])) << 8U) |
                static_cast<std::size_t>(std::to_integer<std::uint8_t>(Wire[Offset + 2U]));
            if (Length > Wire.size() - Offset - 9U)
            {
                Result.Valid = false;
                break;
            }
            if (std::to_integer<std::uint8_t>(Wire[Offset + 3U]) == 0U)
            {
                ++Result.Frames;
                Result.Bytes += Length;
            }
            Offset += 9U + Length;
        }
        return Result;
    }

    auto Fill(std::span<std::byte> Payload)
        -> void
    {
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::byte>(Index & 0xFFU);
    }

    [[nodiscard]] auto ResetAfterControl(H2::Session& Session, Prism::Http2::Detail::WirePump& Pump,
                                         WireCapture& Capture)
        -> Net::awaitable<void>
    {
        const bool Pending = Session.PendingOutputBytes() != 0;
        const auto Posted = Pump.PostControl();
        EXPECT_TRUE(Posted);
        if (Posted && Pending)
            co_await Capture.Written.async_receive(Net::use_awaitable);
        Capture.Calls = 0;
        Capture.Bytes.clear();
    }

    [[nodiscard]] auto MakeRequest(H2::Session& Client)
        -> std::pair<std::int32_t, std::vector<std::byte>>
    {
        Client.SendSettings();
        const auto Stream =
            Client.OpenStream({{":method", "CONNECT"}, {":authority", "flush.test:443"}}, false);
        EXPECT_TRUE(Stream);
        std::vector<std::byte> Request;
        EXPECT_TRUE(Client.Collect(Request));
        return {Stream.value_or(-1), std::move(Request)};
    }

    TEST(TrusttunnelHttp2DataWriter, ServerUses16KiBSubmitBlocks)
    {
        Net::io_context IoContext;
        auto Client = std::make_shared<H2::Session>(IoContext.get_executor(), false);
        auto Server = std::make_shared<H2::Session>(IoContext.get_executor(), true);
        auto Capture = std::make_shared<WireCapture>(IoContext.get_executor());
        auto Wire = MakePump(IoContext.get_executor(), Server, Capture);
        const auto [StreamId, Request] = MakeRequest(*Client);
        ASSERT_GT(StreamId, 0);
        ASSERT_FALSE(Request.empty());
        std::optional<std::expected<Detail::Http2ReadStep, Prism::Fault::Failure>> Prepared;
        RunCoro(IoContext,
                [&]() -> Net::awaitable<void>
                {
                    Prepared.emplace(Detail::ProcessHttp2ReadCompletion(
                        Detail::Http2ReadCompletion{std::span<const std::byte>(Request),
                                                    Prism::IoResult{Request.size(), {}}},
                        Server));
                    co_return;
                }());
        ASSERT_TRUE(Prepared.has_value());
        ASSERT_TRUE(Prepared->has_value());
        std::vector<std::byte> Payload(PayloadBytes);
        Fill(Payload);
        std::optional<Prism::Trusttunnel::Http2ServerResult> Result;
        RunCoro(IoContext,
                [&]() -> Net::awaitable<void>
                {
                    co_await ResetAfterControl(*Server, *Wire, *Capture);
                    Result.emplace(co_await Detail::Http2ServerDataWriter{Server, Wire}(
                        StreamId, std::span<const std::byte>(Payload)));
                    EXPECT_TRUE(co_await Wire->Drain());
                }());

        const auto Stats = CountDataFrames(Capture->Bytes);
        std::printf("T455_SERVER_PUMP_BATCH calls=%zu frames=%zu bytes=%zu\n", Capture->Calls, Stats.Frames,
                    Stats.Bytes);
        ASSERT_TRUE(Result.has_value());
        EXPECT_TRUE(Result->has_value());
        EXPECT_TRUE(Stats.Valid);
        EXPECT_EQ(Stats.Frames, 4U);
        EXPECT_EQ(Stats.Bytes, PayloadBytes);
        // 泵批次装配核心断言：64 KiB 逻辑写在单次（或极少数）物理写内完成，
        // 不再逐 16 KiB 帧串行等待 wire 写完成。
        EXPECT_LE(Capture->Calls, 2U);
    }

    TEST(TrusttunnelHttp2DataWriter, ClientUses16KiBSubmitBlocks)
    {
        Net::io_context IoContext;
        auto Client = std::make_shared<H2::Session>(IoContext.get_executor(), false);
        auto Capture = std::make_shared<WireCapture>(IoContext.get_executor());
        auto Wire = MakePump(IoContext.get_executor(), Client, Capture);
        const auto [StreamId, Request] = MakeRequest(*Client);
        ASSERT_GT(StreamId, 0);
        ASSERT_FALSE(Request.empty());
        std::vector<std::byte> Payload(PayloadBytes);
        Fill(Payload);
        std::optional<Prism::Trusttunnel::Http2ClientResult> Result;
        RunCoro(IoContext,
                [&]() -> Net::awaitable<void>
                {
                    co_await ResetAfterControl(*Client, *Wire, *Capture);
                    Result.emplace(co_await Detail::Http2ClientDataWriter{Client, Wire}(
                        StreamId, std::span<const std::byte>(Payload)));
                    EXPECT_TRUE(co_await Wire->Drain());
                }());

        const auto Stats = CountDataFrames(Capture->Bytes);
        std::printf("T455_CLIENT_PUMP_BATCH calls=%zu frames=%zu bytes=%zu\n", Capture->Calls, Stats.Frames,
                    Stats.Bytes);
        ASSERT_TRUE(Result.has_value());
        EXPECT_TRUE(Result->has_value());
        EXPECT_TRUE(Stats.Valid);
        EXPECT_EQ(Stats.Frames, 4U);
        EXPECT_EQ(Stats.Bytes, PayloadBytes);
        EXPECT_LE(Capture->Calls, 2U);
    }
} // namespace
