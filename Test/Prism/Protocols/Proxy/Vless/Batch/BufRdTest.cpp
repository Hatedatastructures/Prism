/** @file BufRdTest.cpp @brief XUDP 有界预读的碎片和终态契约。 */
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/Vless/XudpDetail/FrameRead.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <iostream>
#include <map>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Fault = Prism::Fault;
    namespace Xudp = Prism::Vless::Xudp;

    /** @brief 按指定分块大小回放输入并交付末尾终态。 */
    class ChunkedInput final : public Prism::IoTransport
    {
    public:
        /** @brief 分块读取测试的输入配置。 */
        struct Input final
        {
            /** @brief 待回放的字节。 */
            std::vector<std::byte> Bytes;
            /** @brief 单次读取的最大字节数。 */
            std::size_t Chunk;
            /** @brief 输入耗尽时交付的终态。 */
            Fault::Failure Terminal;
        };

        /**
         * @brief 创建分块读取载体。
         * @param Executor 交付读取结果的执行器。
         * @param Data 移交的输入配置。
         */
        ChunkedInput(Net::any_io_executor Executor, Input Data)
            : Prism::IoTransport(std::move(Executor)), Bytes_(std::move(Data.Bytes)), Chunk_(Data.Chunk),
              Terminal_(Data.Terminal)
        {
        }

        /**
         * @brief 查询已发起的读取次数。
         * @return 读取次数。
         */
        [[nodiscard]] auto Reads() const noexcept
            -> std::size_t
        {
            return Reads_;
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++Reads_;
            const auto Count = (std::min)({Buffer.size(), Chunk_, Bytes_.size() - Offset_});
            if (Count != 0U)
                std::memcpy(Buffer.data(), Bytes_.data() + Offset_, Count);
            Offset_ += Count;
            Fault::Failure Failure;
            if (Offset_ == Bytes_.size())
            {
                Failure = Terminal_;
            }
            PostResult(Executor(), std::move(Handler), {Count, Failure});
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0U, {Fault::Code::NotSupported}});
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

    private:
        std::vector<std::byte> Bytes_;
        std::size_t Chunk_;
        Fault::Failure Terminal_;
        std::size_t Offset_{0U};
        std::size_t Reads_{0U};
    };

    /**
     * @brief 构造带载荷的 XUDP Keep 帧。
     * @param Id 会话标识。
     * @param Payload 要复制的载荷；长度须能用 16 位表示。
     * @return 拥有的帧字节。
     */
    [[nodiscard]] auto KeepFrame(const std::uint16_t Id, const std::vector<std::uint8_t>& Payload)
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Result{std::byte{0}, std::byte{4},
            std::byte{static_cast<std::uint8_t>(Id >> 8U)}, std::byte{static_cast<std::uint8_t>(Id)},
            std::byte{2}, std::byte{1}, std::byte{static_cast<std::uint8_t>(Payload.size() >> 8U)},
            std::byte{static_cast<std::uint8_t>(Payload.size())}};
        for (const auto Byte : Payload)
            Result.push_back(std::byte{Byte});
        return Result;
    }

    /** @brief 保存读帧测试的帧、终态和排空结果。 */
    struct Observation final
    {
        std::vector<Xudp::Frame> Frames;
        Fault::Failure Terminal;
        std::size_t Reads{0U};
        bool Drained{false};
    };

    /**
     * @brief 连续读取帧并保存终态和排空结果。
     * @param Carrier 共享持有的测试载体。
     * @param[out] Result 接收观察结果，须保持有效至协程结束。
     * @return 等待读帧循环和载体排空结束。
     */
    auto RunReader(std::shared_ptr<ChunkedInput> Carrier, Observation& Result)
        -> Net::awaitable<void>
    {
        Xudp::FrameRead Input(Carrier);
        while (true)
        {
            auto Frame = co_await Xudp::ReadBufferedFrame(Input);
            if (!Frame)
            {
                Result.Terminal = Frame.error();
                break;
            }
            Result.Frames.push_back(std::move(*Frame));
        }
        Result.Reads = Carrier->Reads();
        const auto Closed = Carrier->Close();
        const auto Drained = co_await Carrier->Activity()->Drain();
        Result.Drained = Closed.has_value() && Drained.has_value();
    }

    /**
     * @brief 驱动指定分块和终态的读帧场景。
     * @param Wire 移交的帧字节。
     * @param Chunk 单次读取的字节上限。
     * @param Terminal 输入耗尽时交付的终态。
     * @return 收集到的帧、终态和排空结果。
     */
    [[nodiscard]] auto Observe(std::vector<std::byte> Wire, const std::size_t Chunk, Fault::Failure Terminal)
        -> Observation
    {
        Net::io_context Io;
        auto Carrier = std::make_shared<ChunkedInput>(Io.get_executor(),
            ChunkedInput::Input{std::move(Wire), Chunk, Terminal});
        Observation Result;
        std::exception_ptr Failure;
        Net::co_spawn(Io, RunReader(Carrier, Result),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Failure);
        EXPECT_TRUE(Result.Drained);
        return Result;
    }

    TEST(XudpBufferedReader, EightAssociationsEightPacketsPreserveOrderAcrossReadWindows)
    {
        std::vector<std::byte> Wire;
        for (std::uint8_t Packet = 0; Packet < 8U; ++Packet)
        {
            for (std::uint16_t Association = 1; Association <= 8U; ++Association)
            {
                const auto Frame = KeepFrame(Association, std::vector<std::uint8_t>(1200U, Packet));
                Wire.insert(Wire.end(), Frame.begin(), Frame.end());
            }
        }
        const auto Result = Observe(std::move(Wire), 65536U, {Fault::Code::Eof});
        ASSERT_EQ(Result.Frames.size(), 64U);
        for (std::size_t Index = 0; Index < Result.Frames.size(); ++Index)
        {
            EXPECT_EQ(Result.Frames[Index].SessionId, Index % 8U + 1U);
            EXPECT_EQ(Result.Frames[Index].Payload, std::vector<std::uint8_t>(1200U, Index / 8U));
        }
        EXPECT_EQ(Result.Terminal.Code, Fault::Code::Eof);
        EXPECT_EQ(Result.Reads, 19U);
    }

    TEST(XudpBufferedReader, MultipleFramesPrecedeEofInSameRead)
    {
        auto Wire = KeepFrame(1U, {1U, 2U, 3U});
        const auto Second = KeepFrame(2U, {4U, 5U});
        Wire.insert(Wire.end(), Second.begin(), Second.end());
        const auto Result = Observe(std::move(Wire), 4096U, {Fault::Code::Eof});
        ASSERT_EQ(Result.Frames.size(), 2U);
        EXPECT_EQ(Result.Frames[0].SessionId, 1U);
        EXPECT_EQ(Result.Frames[0].Payload, (std::vector<std::uint8_t>{1U, 2U, 3U}));
        EXPECT_EQ(Result.Frames[1].SessionId, 2U);
        EXPECT_EQ(Result.Frames[1].Payload, (std::vector<std::uint8_t>{4U, 5U}));
        EXPECT_EQ(Result.Terminal.Code, Fault::Code::Eof);
        EXPECT_EQ(Result.Reads, 1U);
    }

    /**
     * @brief 使用独立读取调用连续读取两帧。
     * @param Carrier 共享持有的测试载体。
     * @param[out] Result 接收观察结果，须保持有效至协程结束。
     * @return 等待读帧及载体排空结束。
     */
    auto ReadIndependentFrames(std::shared_ptr<ChunkedInput> Carrier, Observation& Result)
        -> Net::awaitable<void>
    {
        auto First = co_await Xudp::ReadFrame(Carrier);
        auto Second = co_await Xudp::ReadFrame(Carrier);
        if (First)
            Result.Frames.push_back(std::move(*First));
        if (Second)
            Result.Frames.push_back(std::move(*Second));
        const auto Closed = Carrier->Close();
        const auto Drained = co_await Carrier->Activity()->Drain();
        Result.Drained = Closed.has_value() && Drained.has_value();
    }

    TEST(XudpBufferedReader, IndependentReadFrameCallsDoNotConsumeFollowingFrame)
    {
        auto Wire = KeepFrame(1U, {1U});
        const auto Second = KeepFrame(2U, {2U});
        Wire.insert(Wire.end(), Second.begin(), Second.end());
        Net::io_context Io;
        auto Carrier = std::make_shared<ChunkedInput>(Io.get_executor(),
            ChunkedInput::Input{std::move(Wire), 4096U, {Fault::Code::Eof}});
        Observation Result;
        std::exception_ptr Failure;
        Net::co_spawn(Io, ReadIndependentFrames(Carrier, Result),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        ASSERT_FALSE(Failure);
        ASSERT_EQ(Result.Frames.size(), 2U);
        EXPECT_EQ(Result.Frames[0].SessionId, 1U);
        EXPECT_EQ(Result.Frames[1].SessionId, 2U);
        EXPECT_TRUE(Result.Drained);
    }

    TEST(XudpBufferedReader, OneByteFragmentsAndTruncatedFrame)
    {
        auto Wire = KeepFrame(3U, {7U, 8U, 9U});
        const auto Partial = KeepFrame(4U, {10U, 11U});
        Wire.insert(Wire.end(), Partial.begin(), Partial.end() - 1);
        const auto Result = Observe(std::move(Wire), 1U, {Fault::Code::Eof});
        ASSERT_EQ(Result.Frames.size(), 1U);
        EXPECT_EQ(Result.Frames[0].Payload, (std::vector<std::uint8_t>{7U, 8U, 9U}));
        EXPECT_EQ(Result.Terminal.Code, Fault::Code::BadMessage);
    }

    TEST(XudpBufferedReader, CompleteFramePrecedesNativeReset)
    {
        const auto Reset = std::make_error_code(std::errc::connection_reset);
        const auto Result = Observe(KeepFrame(5U, {42U}), 4096U, {Fault::Code::ConnectionReset, Reset});
        ASSERT_EQ(Result.Frames.size(), 1U);
        EXPECT_EQ(Result.Frames[0].Payload, (std::vector<std::uint8_t>{42U}));
        EXPECT_EQ(Result.Terminal.Code, Fault::Code::ConnectionReset);
        EXPECT_EQ(Result.Terminal.Native, Reset);
    }

    TEST(XudpBufferedReader, MaximumPayloadCrossesBoundedBuffer)
    {
        const std::vector<std::uint8_t> Payload(65535U, 0xA5U);
        const auto Result = Observe(KeepFrame(6U, Payload), 4096U, {Fault::Code::Eof});
        ASSERT_EQ(Result.Frames.size(), 1U);
        EXPECT_EQ(Result.Frames[0].Payload, Payload);
        EXPECT_EQ(Result.Terminal.Code, Fault::Code::Eof);
        EXPECT_GT(Result.Reads, 1U);
    }

    TEST(XudpBufferedReader, TruncatedImmediatelyAfterHeaderIsBadMessage)
    {
        const std::vector<std::byte> Header{std::byte{0}, std::byte{4}, std::byte{0}, std::byte{1},
            std::byte{2}, std::byte{1}};
        const auto Result = Observe(Header, 4096U, {Fault::Code::Eof});
        EXPECT_TRUE(Result.Frames.empty());
        EXPECT_EQ(Result.Terminal.Code, Fault::Code::BadMessage);
    }

    /** @brief 记录每次实际读取字节数的 TCP 测试载体。 */
    class MeasuredSocketInput final : public Prism::IoTransport
    {
    public:
        explicit MeasuredSocketInput(Net::ip::tcp::socket Socket)
            : Prism::IoTransport(Socket.get_executor()), Socket_(std::move(Socket))
        {
        }

        [[nodiscard]] auto Sizes() const noexcept
            -> const std::vector<std::size_t>&
        {
            return Sizes_;
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Socket_.async_read_some(Net::buffer(Buffer.data(), Buffer.size()),
                [this, Handler = std::move(Handler)](boost::system::error_code Error,
                    std::size_t Count) mutable
                {
                    if (Count != 0U)
                        Sizes_.push_back(Count);
                    PostResult(Executor(), std::move(Handler),
                        {Count, Fault::FromNative(static_cast<std::error_code>(Error))});
                });
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0U, {Fault::Code::NotSupported}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            boost::system::error_code Error;
            Socket_.close(Error);
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            boost::system::error_code Error;
            Socket_.cancel(Error);
            return {};
        }

    private:
        Net::ip::tcp::socket Socket_;
        std::vector<std::size_t> Sizes_;
    };

    /**
     * @brief 向回环连接写入八个关联各八帧并请求写半关闭。
     * @param Socket 共享持有的写入端 socket。
     * @return 等待帧写入和半关闭请求结束。
     */
    auto WriteEightByEight(std::shared_ptr<Net::ip::tcp::socket> Socket)
        -> Net::awaitable<void>
    {
        for (std::uint8_t Packet = 0; Packet < 8U; ++Packet)
        {
            for (std::uint16_t Id = 1; Id <= 8U; ++Id)
            {
                const auto Wire = KeepFrame(Id, std::vector<std::uint8_t>(1200U, Packet));
                co_await Net::async_write(*Socket, Net::buffer(Wire), Net::use_awaitable);
            }
        }
        boost::system::error_code Error;
        Socket->shutdown(Net::ip::tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
    }

    /**
     * @brief 连续读取回环 socket 中的帧并记录终态。
     * @param Carrier 共享持有的测试载体。
     * @param[out] Result 接收观察结果，须保持有效至协程结束。
     * @return 等待读帧和载体排空结束。
     */
    auto ReadMeasuredSocket(std::shared_ptr<MeasuredSocketInput> Carrier, Observation& Result)
        -> Net::awaitable<void>
    {
        Xudp::FrameRead Input(Carrier);
        while (true)
        {
            auto Frame = co_await Xudp::ReadBufferedFrame(Input);
            if (!Frame)
            {
                Result.Terminal = Frame.error();
                break;
            }
            Result.Frames.push_back(std::move(*Frame));
        }
        Result.Reads = Carrier->Sizes().size();
        const auto Closed = Carrier->Close();
        const auto Drained = co_await Carrier->Activity()->Drain();
        Result.Drained = Closed.has_value() && Drained.has_value();
    }

    /**
     * @brief 驱动回环帧收发并收集实际读取大小。
     * @param Io 驱动 socket 的事件循环，须保持至协程结束。
     * @param[out] Result 接收帧与终态，须保持至协程结束。
     * @param[out] Sizes 接收读取大小，须保持至协程结束。
     * @return 等待两端协程结束。
     */
    auto MeasureSocketReads(Net::io_context& Io, Observation& Result, std::vector<std::size_t>& Sizes)
        -> Net::awaitable<void>
    {
        using Tcp = Net::ip::tcp;
        Tcp::acceptor Acceptor(Io, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        auto Client = std::make_shared<Tcp::socket>(Io);
        co_await Client->async_connect(Acceptor.local_endpoint(), Net::use_awaitable);
        auto Carrier =
            std::make_shared<MeasuredSocketInput>(co_await Acceptor.async_accept(Net::use_awaitable));
        using Net::experimental::awaitable_operators::operator&&;
        co_await (WriteEightByEight(Client) && ReadMeasuredSocket(Carrier, Result));
        Sizes = Carrier->Sizes();
    }

    TEST(XudpBufferedReader, LoopbackEightByEightReportsReadSizesAndPreservesFrames)
    {
        Net::io_context Io;
        Observation Result;
        std::vector<std::size_t> Sizes;
        std::exception_ptr Failure;
        Net::co_spawn(Io, MeasureSocketReads(Io, Result, Sizes),
            [&Failure](std::exception_ptr Error) { Failure = Error; });
        Io.run();
        ASSERT_FALSE(Failure);
        ASSERT_TRUE(Result.Drained);
        ASSERT_EQ(Result.Frames.size(), 64U);
        for (std::size_t Index = 0; Index < Result.Frames.size(); ++Index)
        {
            EXPECT_EQ(Result.Frames[Index].SessionId, Index % 8U + 1U);
            EXPECT_EQ(Result.Frames[Index].Payload, std::vector<std::uint8_t>(1200U, Index / 8U));
        }
        EXPECT_EQ(Result.Terminal.Code, Fault::Code::Eof);
        std::map<std::size_t, std::size_t> Histogram;
        for (const auto Size : Sizes)
            ++Histogram[Size];
        for (const auto& [Size, Count] : Histogram)
            std::cout << "XUDP_READ_BYTES " << Size << " " << Count << '\n';
    }
} // namespace
