/**
 * @file ReadTest.cpp
 * @brief Prism Common Read 窗口和部分错误契约测试。
 */

#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Fault = Prism::Fault;

    template <typename Factory>
    auto RunCoro(Net::io_context& IoContext, Factory FactoryFn)
        -> void
    {
        std::exception_ptr Failure;
        bool Finished = false;
        Net::co_spawn(IoContext, FactoryFn(),
            [&Failure, &Finished](std::exception_ptr ErrorValue)
            {
                Failure = std::move(ErrorValue);
                Finished = true;
            });
        IoContext.run();
        EXPECT_TRUE(Finished);
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /** @brief 同一次 I/O 回执交付部分字节和原生错误。 */
    class PartialErrorTransport final : public Prism::IoTransport
    {
    public:
        explicit PartialErrorTransport(Net::any_io_executor Executor) : Prism::IoTransport(Executor)
        {
        }

        [[nodiscard]] auto ReadCalls() const noexcept
            -> std::size_t
        {
            return ReadCalls_;
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            std::size_t Count = 0U;
            if (ReadCalls_++ == 0)
            {
                Count = (std::min)(Buffer.size(), Bytes_.size());
            }
            std::copy_n(Bytes_.begin(), Count, Buffer.begin());
            PostResult(Executor(), std::move(Handler), {Count, ResetFailure()});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            const auto Count = (std::min)(Buffer.size(), Bytes_.size());
            PostResult(Executor(), std::move(Handler), {Count, ResetFailure()});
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
        [[nodiscard]] static auto ResetFailure() noexcept
            -> Fault::Failure
        {
            return Fault::FromNative(std::make_error_code(std::errc::connection_reset));
        }

        const std::array<std::byte, 2> Bytes_{std::byte{0xA1}, std::byte{0xA2}};
        std::size_t ReadCalls_{0};
    };

    /** @brief 先交付有效前缀，再返回带 reset cause 的非法 overreport。 */
    class ExactIoOverreportTransport final : public Prism::IoTransport
    {
    public:
        /** @brief 指定模拟载体何时回报超出缓冲大小的字节数。 */
        enum class Mode : std::uint8_t
        {
            /** @brief 先交付有效前缀，再回报超出大小的结果。 */
            AfterValidPrefix,
            /** @brief 首次读取即回报超出大小的结果。 */
            FirstRead,
            /** @brief 首次写入即回报超出大小的结果。 */
            FirstWrite
        };

        explicit ExactIoOverreportTransport(Net::any_io_executor Executor,
            Mode OverreportMode = Mode::AfterValidPrefix)
            : Prism::IoTransport(Executor), Executor_(std::move(Executor)), OverreportMode_(OverreportMode)
        {
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_;
        }

        [[nodiscard]] auto Written() const noexcept
            -> std::span<const std::uint8_t>
        {
            return Written_;
        }

        [[nodiscard]] auto ReadCalls() const noexcept
            -> std::size_t
        {
            return ReadCalls_;
        }

        [[nodiscard]] auto WriteCalls() const noexcept
            -> std::size_t
        {
            return WriteCalls_;
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++ReadCalls_;
            if (ReadCalls_ == 1U && OverreportMode_ == Mode::FirstRead)
            {
                Prism::IoTransport::PostResult(Executor_, std::move(Handler),
                    {Buffer.size() + 1U, ResetFailure()});
                return;
            }
            const auto Count = (std::min)(Buffer.size(), std::size_t{2});
            if (ReadCalls_ == 1U)
            {
                std::fill_n(Buffer.begin(), Count, std::byte{0xA1});
                Prism::IoTransport::PostResult(Executor_, std::move(Handler), {Count, {}});
                return;
            }
            Prism::IoTransport::PostResult(Executor_, std::move(Handler),
                {Buffer.size() + 1U, ResetFailure()});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++WriteCalls_;
            if (WriteCalls_ == 1U && OverreportMode_ == Mode::FirstWrite)
            {
                Prism::IoTransport::PostResult(Executor_, std::move(Handler),
                    {Buffer.size() + 1U, ResetFailure()});
                return;
            }
            const auto Count = (std::min)(Buffer.size(), std::size_t{2});
            if (WriteCalls_ == 1U)
            {
                const auto* First = reinterpret_cast<const std::uint8_t*>(Buffer.data());
                Written_.insert(Written_.end(), First, First + Count);
                Prism::IoTransport::PostResult(Executor_, std::move(Handler), {Count, {}});
                return;
            }
            Prism::IoTransport::PostResult(Executor_, std::move(Handler),
                {Buffer.size() + 1U, ResetFailure()});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), {});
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
        [[nodiscard]] static auto ResetFailure()
            -> Fault::Failure
        {
            return Fault::FromNative(std::make_error_code(std::errc::connection_reset));
        }

        Net::any_io_executor Executor_;
        Mode OverreportMode_;
        std::vector<std::uint8_t> Written_;
        std::size_t ReadCalls_{0};
        std::size_t WriteCalls_{0};
        bool Closed_{false};
    };
} // namespace

TEST(CommonRead, ExactIoRejectsOverreportedReadWithoutCountingInvalidBytes)
{
    Net::io_context Io;
    auto Raw = std::make_shared<ExactIoOverreportTransport>(Io.get_executor());
    std::array<std::uint8_t, 4> Buffer{};
    Prism::IoResult Result;

    RunCoro(Io, [&]() -> Net::awaitable<void>
        { Result = co_await Prism::Protocol::Common::ReadExactIo(Raw, Buffer); });

    EXPECT_EQ(Result.Bytes, 2U);
    EXPECT_EQ(Result.Failure.Code, Fault::Code::IoError);
    EXPECT_EQ(Result.Failure.Native, std::make_error_code(std::errc::connection_reset));
    EXPECT_EQ(Buffer[0], 0xA1U);
    EXPECT_EQ(Buffer[1], 0xA1U);
    EXPECT_EQ(Raw->ReadCalls(), 2U);
}

TEST(CommonRead, WriteAllIoRejectsOverreportedWriteWithoutCountingInvalidBytes)
{
    Net::io_context Io;
    auto Raw = std::make_shared<ExactIoOverreportTransport>(Io.get_executor());
    const std::array<std::uint8_t, 4> Buffer{0xB1, 0xB2, 0xB3, 0xB4};
    Prism::IoResult Result;

    RunCoro(Io, [&]() -> Net::awaitable<void>
        { Result = co_await Prism::Protocol::Common::WriteAllIo(Raw, Buffer); });

    EXPECT_EQ(Result.Bytes, 2U);
    EXPECT_EQ(Result.Failure.Code, Fault::Code::IoError);
    EXPECT_EQ(Result.Failure.Native, std::make_error_code(std::errc::connection_reset));
    EXPECT_EQ(Raw->WriteCalls(), 2U);
    ASSERT_EQ(Raw->Written().size(), 2U);
    EXPECT_EQ(Raw->Written()[0], Buffer[0]);
    EXPECT_EQ(Raw->Written()[1], Buffer[1]);
}

TEST(CommonRead, ExactIoRejectsFirstReadOverreportWithoutCountingInvalidBytes)
{
    Net::io_context Io;
    auto Raw = std::make_shared<ExactIoOverreportTransport>(Io.get_executor(),
        ExactIoOverreportTransport::Mode::FirstRead);
    std::array<std::uint8_t, 4> Buffer{};
    Prism::IoResult Result;

    RunCoro(Io, [&]() -> Net::awaitable<void>
        { Result = co_await Prism::Protocol::Common::ReadExactIo(Raw, Buffer); });

    EXPECT_EQ(Result.Bytes, 0U);
    EXPECT_EQ(Result.Failure.Code, Fault::Code::IoError);
    EXPECT_EQ(Result.Failure.Native, std::make_error_code(std::errc::connection_reset));
    EXPECT_EQ(Raw->ReadCalls(), 1U);
}

TEST(CommonRead, WriteAllIoRejectsFirstWriteOverreportWithoutCountingInvalidBytes)
{
    Net::io_context Io;
    auto Raw = std::make_shared<ExactIoOverreportTransport>(Io.get_executor(),
        ExactIoOverreportTransport::Mode::FirstWrite);
    const std::array<std::uint8_t, 4> Buffer{0xB1, 0xB2, 0xB3, 0xB4};
    Prism::IoResult Result;

    RunCoro(Io, [&]() -> Net::awaitable<void>
        { Result = co_await Prism::Protocol::Common::WriteAllIo(Raw, Buffer); });

    EXPECT_EQ(Result.Bytes, 0U);
    EXPECT_EQ(Result.Failure.Code, Fault::Code::IoError);
    EXPECT_EQ(Result.Failure.Native, std::make_error_code(std::errc::connection_reset));
    EXPECT_EQ(Raw->WriteCalls(), 1U);
    EXPECT_TRUE(Raw->Written().empty());
}

TEST(CommonRead, ExactIoPreservesBytesAndNativeErrorFromSameRead)
{
    Net::io_context Io;
    auto Raw = std::make_shared<PartialErrorTransport>(Io.get_executor());
    std::array<std::uint8_t, 2> Buffer{};
    RunCoro(Io,
        [&]() -> Net::awaitable<void>
        {
            const auto Result = co_await Prism::Protocol::Common::ReadExactIo(Raw, Buffer);
            EXPECT_EQ(Result.Bytes, Buffer.size());
            EXPECT_EQ(Result.Failure.Code, Fault::Code::ConnectionReset);
            EXPECT_EQ(Result.Failure.Native, std::make_error_code(std::errc::connection_reset));
            EXPECT_EQ(Buffer, (std::array<std::uint8_t, 2>{0xA1, 0xA2}));
        });
    EXPECT_EQ(Raw->ReadCalls(), 1U);
}

TEST(CommonRead, TransmissionReadExactPreservesPartialCountWithError)
{
    Net::io_context Io;
    auto Raw = std::make_shared<PartialErrorTransport>(Io.get_executor());
    std::array<std::byte, 2> Buffer{};
    std::error_code Error;
    std::size_t Count = 0;

    RunCoro(Io,
        [&]() -> Net::awaitable<void>
        {
            const auto Result = co_await Raw->ReadExact(Buffer);
            Error = Prism::Fault::ToNative(Result.Failure);
            Count = Result.Bytes;
        });

    EXPECT_EQ(Count, 2U);
    EXPECT_EQ(Error, std::make_error_code(std::errc::connection_reset));
}

TEST(CommonRead, TransmissionWriteExactPreservesPartialCountWithError)
{
    Net::io_context Io;
    auto Raw = std::make_shared<PartialErrorTransport>(Io.get_executor());
    const std::array<std::byte, 2> Buffer{std::byte{0xB1}, std::byte{0xB2}};
    std::error_code Error;
    std::size_t Count = 0;

    RunCoro(Io,
        [&]() -> Net::awaitable<void>
        {
            const auto Result = co_await Raw->WriteExact(Buffer);
            Error = Prism::Fault::ToNative(Result.Failure);
            Count = Result.Bytes;
        });

    EXPECT_EQ(Count, 2U);
    EXPECT_EQ(Error, std::make_error_code(std::errc::connection_reset));
}
