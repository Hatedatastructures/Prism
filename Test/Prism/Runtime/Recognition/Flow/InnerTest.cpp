/** @file InnerTest.cpp @brief 内层探测终态与回放交接回归。 */
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Runtime/Recognition/Profile/Profile.hpp>

#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <expected>
#include <memory>
#include <span>
#include <system_error>
#include <TestSupport/Fixtures/Runtime/RunHelp.hpp>
#include <TestSupport/Fixtures/Wire/StreamFact.hpp>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace Core = Prism::Recognition;

    /** @brief 模拟读取时同时返回终止错误和可选字节的载体。 */
    class TerminalTransport final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 创建可在终止错误旁返回可选字节的测试载体。
         * @param Executor 按值交给基类的执行器。
         * @param WithBytes 读取缓冲非空时是否返回一个字节。
         */
        TerminalTransport(Net::any_io_executor Executor, const bool WithBytes)
            : Prism::IoTransport(std::move(Executor)), WithBytes_(WithBytes)
        {
        }

        /**
         * @brief 查询测试载体是否尚未关闭。
         * @return 未关闭时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_;
        }

        /** @brief StartRead 的累计调用数。 */
        std::size_t Reads{0};

    private:
        /**
         * @brief 投递 TLS 握手失败及可选的一个前缀字节。
         * @param[out] Buffer 可选写入首字节的借用缓冲，须保持至完成处理返回。
         * @param Handler 接收字节数和固定终止错误的完成回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++Reads;
            unsigned int Count = 0U;
            if (WithBytes_ && !Buffer.empty())
            {
                Count = 1U;
            }
            if (Count != 0U)
                Buffer.front() = std::byte{0xA5};
            PostResult(Executor(), std::move(Handler),
                {Count, {Prism::Fault::Code::TlsHsfail, std::make_error_code(std::errc::connection_reset)}});
        }

        /**
         * @brief 投递不支持写入的结果。
         * @param 1 未使用的输入缓冲。
         * @param Handler 接收 NotSupported 结果的完成回调。
         */
        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::NotSupported}});
        }

        /**
         * @brief 投递成功的写半关闭结果。
         * @param Handler 接收结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {});
        }

        /**
         * @brief 设置测试载体关闭标志。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;
            return {};
        }

        /**
         * @brief 模拟成功的取消控制动作。
         * @return 始终返回成功，不改变关闭标志。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

        /** @brief 非空读取缓冲是否接收一个前缀字节。 */
        bool WithBytes_;
        /** @brief 关闭动作是否已调用。 */
        bool Closed_{false};
    };

    /** @brief 记录内层协议识别和读取终止错误的观测结果。 */
    struct TerminalObservation final
    {
        /** @brief 内层接纳失败结果。 */
        Prism::Fault::Failure AcceptFailure;
        /** @brief 内层处理器读取观察到的失败。 */
        Prism::Fault::Failure ReadFailure;
        /** @brief 内层处理器读取的字节数。 */
        std::size_t ReadBytes{0};
        /** @brief 底层测试载体的读取次数。 */
        std::size_t Reads{0};
        /** @brief 内层处理器缓冲的首字节。 */
        std::byte ReadByte{};
        /** @brief 内层接纳处理器是否被调用。 */
        bool HandlerCalled{false};
        /** @brief 工厂是否意外返回了接纳成功。 */
        bool UnexpectedAccept{false};
        /** @brief 场景结束时载体是否报告关闭。 */
        bool Closed{false};
        /** @brief 场景结束时载体活动是否报告退休。 */
        bool Retired{false};
    };

    /**
     * @brief 记录内层读取结果并返回协议错误。
     * @param Observation 按值持有的观测状态。
     * @param Input 按值接收的内层入站流。
     * @return 读取结果已记录后返回 ProtocolError。
     */
    auto ObserveInner(std::shared_ptr<TerminalObservation> Observation,
        Prism::Contract::StreamAcceptInput Input)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        Observation->HandlerCalled = true;
        std::array<std::byte, 2> Buffer{};
        const auto Read = co_await Input.Inbound->ReadSome(Buffer);
        Observation->ReadBytes = Read.Bytes;
        Observation->ReadByte = Buffer.front();
        Observation->ReadFailure = Read.Failure;
        co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
    }

    /** @brief 持有内层协议终止读取测试所需的工厂、载体和结果。 */
    struct TerminalRequest final
    {
        /** @brief 内层接纳工厂。 */
        std::shared_ptr<Prism::Contract::StreamFactory> Factory;
        /** @brief 共享持有的入站载体。 */
        Prism::SharedIoTransport Inbound;
        /** @brief 识别使用的共享字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        /** @brief 接收场景观察结果的共享状态。 */
        std::shared_ptr<TerminalObservation> Observation;
    };

    /**
     * @brief 调用内层接纳并记录失败或意外成功。
     * @param Request 按值持有的工厂、载体、字节池和观测状态。
     * @return 接纳失败并记录错误后完成；意外成功且有传输时先请求关闭并等待活动排空。
     */
    auto AcceptTerminal(TerminalRequest Request)
        -> Net::awaitable<void>
    {
        auto Result = co_await Request.Factory->Accept({Request.Inbound, {}, Request.Bytes});
        if (!Result)
        {
            Request.Observation->AcceptFailure = Result.error();
            co_return;
        }
        Request.Observation->UnexpectedAccept = true;
        if (auto Transport = Result->Transport())
        {
            (void)Transport->Close();
            (void)co_await Transport->Activity()->Drain();
        }
    }

    /**
     * @brief 运行一次内层识别和终止读取场景。
     * @param Match 是否在探测非空时返回结构匹配。
     * @param WithBytes 测试载体是否在错误旁提供前缀字节。
     * @return 包含接纳、读取和载体终态的观测值。
     */
    auto RunTerminal(const bool Match, const bool WithBytes)
        -> TerminalObservation
    {
        Net::io_context Io;
        auto Transport = std::make_shared<TerminalTransport>(Io.get_executor(), WithBytes);
        auto Bytes = std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{64U, 2U});
        auto Observation = std::make_shared<TerminalObservation>();
        auto Binding = std::make_shared<Core::InnerProtocolBinding>();
        Binding->Spec.Id = 1U;
        Binding->Spec.Protocol = Prism::Contract::ProtocolType::Http;
        Binding->Spec.Inspect = [Match](const Core::ProbeSnapshot& Snapshot)
        {
            if (Match && !Snapshot.Empty())
            {
                return Core::MatchState::Structural;
            }
            return Core::MatchState::NeedMore;
        };
        Binding->Accept = std::make_shared<Prism::Testing::StreamFact>(
            [Observation](Prism::Contract::StreamAcceptInput Input)
            { return ObserveInner(Observation, std::move(Input)); });
        auto Factory = Core::MakeInnerProtocolDispatch({Binding});
        Prism::Testing::RunCoro(Io, AcceptTerminal({Factory, Transport, Bytes, Observation}));
        Observation->Reads = Transport->Reads;
        Observation->Closed = !Transport->IsOpen();
        Observation->Retired = Transport->Activity()->IsRetired();
        return *Observation;
    }

    TEST(InnerProtocolDispatch, RejectedProbePreservesTypedTerminalWithPrefix)
    {
        const auto Result = RunTerminal(false, true);
        EXPECT_FALSE(Result.UnexpectedAccept);
        EXPECT_FALSE(Result.HandlerCalled);
        EXPECT_EQ(Result.AcceptFailure.Code, Prism::Fault::Code::TlsHsfail);
        EXPECT_EQ(Result.AcceptFailure.Native, std::make_error_code(std::errc::connection_reset));
        EXPECT_EQ(Result.Reads, 1U);
        EXPECT_TRUE(Result.Closed);
        EXPECT_TRUE(Result.Retired);
    }

    TEST(InnerProtocolDispatch, WinnerReceivesPrefixAndOriginalTypedTerminal)
    {
        const auto Result = RunTerminal(true, true);
        EXPECT_FALSE(Result.UnexpectedAccept);
        EXPECT_TRUE(Result.HandlerCalled);
        EXPECT_EQ(Result.ReadBytes, 1U);
        EXPECT_EQ(Result.ReadByte, std::byte{0xA5});
        EXPECT_EQ(Result.ReadFailure.Code, Prism::Fault::Code::TlsHsfail);
        EXPECT_EQ(Result.ReadFailure.Native, std::make_error_code(std::errc::connection_reset));
        EXPECT_EQ(Result.AcceptFailure.Code, Prism::Fault::Code::ProtocolError);
        EXPECT_EQ(Result.Reads, 1U);
        EXPECT_TRUE(Result.Closed);
        EXPECT_TRUE(Result.Retired);
    }

    TEST(InnerProtocolDispatch, EmptyReadPreservesTypedTerminal)
    {
        const auto Result = RunTerminal(false, false);
        EXPECT_FALSE(Result.UnexpectedAccept);
        EXPECT_FALSE(Result.HandlerCalled);
        EXPECT_EQ(Result.AcceptFailure.Code, Prism::Fault::Code::TlsHsfail);
        EXPECT_EQ(Result.AcceptFailure.Native, std::make_error_code(std::errc::connection_reset));
        EXPECT_EQ(Result.Reads, 1U);
        EXPECT_TRUE(Result.Closed);
        EXPECT_TRUE(Result.Retired);
    }
} // namespace
