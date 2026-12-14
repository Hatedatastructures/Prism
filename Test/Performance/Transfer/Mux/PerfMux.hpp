/**
 * @file PerfMux.hpp
 * @brief Mux 多 lane 性能场景的配置、结果与入口契约。
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace TransferPerfMux
{
    inline constexpr std::uint64_t InitialHash = 1469598103934665603ULL;
    inline constexpr std::size_t TotalBytes = 64ULL * 1024 * 1024;
    inline constexpr std::size_t BlockSize = 64ULL * 1024;
    inline constexpr std::size_t SmallFragmentBytes = 7;
    inline constexpr std::size_t FragmentBytes = 16ULL * 1024;
    inline constexpr std::size_t RoundCount = 5;
    inline constexpr std::size_t MaxLaneCount = 4;
    inline constexpr std::array<std::size_t, 3> LaneCounts{1, 2, 4};

    namespace Detail
    {
        /**
         * @brief 获取布尔值对应的报告文本。
         * @param Value 报告条件。
         * @return 指向静态的 yes 或 no 文本。
         */
        [[nodiscard]] inline auto YesOrNo(const bool Value) noexcept
            -> const char*
        {
            if (Value)
            {
                return "yes";
            }
            return "no";
        }

        /**
         * @brief 获取写方向关闭请求的报告文本。
         * @param Submitted 写方向关闭请求是否已返回。
         * @return 指向静态的 submitted 或 missing 文本。
         */
        [[nodiscard]] inline auto FinSubmissionText(const bool Submitted) noexcept
            -> const char*
        {
            if (Submitted)
            {
                return "submitted";
            }
            return "missing";
        }

        /**
         * @brief 获取写方向终止排空结果的报告文本。
         * @param Drained 终止排空是否成功返回。
         * @return 指向静态的 drained 或 pending 文本。
         */
        [[nodiscard]] inline auto FinDrainText(const bool Drained) noexcept
            -> const char*
        {
            if (Drained)
            {
                return "drained";
            }
            return "pending";
        }

        /**
         * @brief 获取清理状态的报告文本。
         * @param Clean 是否完成清理。
         * @return 指向静态的 clean 或 leaked 文本。
         */
        [[nodiscard]] inline auto CleanupText(const bool Clean) noexcept
            -> const char*
        {
            if (Clean)
            {
                return "clean";
            }
            return "leaked";
        }

        /**
         * @brief 获取本轮流启动顺序的报告文本。
         * @param Forward 是否使用正向顺序。
         * @return 指向静态的顺序文本。
         */
        [[nodiscard]] inline auto RoundOrderText(const bool Forward) noexcept
            -> const char*
        {
            if (Forward)
            {
                return "ascending_AB";
            }
            return "descending_BA";
        }
    } // namespace Detail

    /** @brief 保存一条多路复用流的传输与关闭观察。 */
    struct MuxLaneResult final
    {
        /** @brief 从零开始的流索引。 */
        std::size_t LaneId{0};
        /** @brief 客户端发送的字节数。 */
        std::size_t Sent{0};
        /** @brief 客户端接收的字节数。 */
        std::size_t Received{0};
        /** @brief 服务端读取的字节数。 */
        std::size_t ServerInputBytes{0};
        /** @brief 双端观察到的部分 I/O 次数。 */
        std::size_t PartialIo{0};
        /** @brief 此流向协调者发送结束通知的次数。 */
        std::size_t CompletionSignals{0};
        /** @brief 此流记录的错误次数。 */
        std::size_t Errors{0};
        /** @brief 预期输入数据的哈希。 */
        std::uint64_t ExpectedInputHash{InitialHash};
        /** @brief 服务端读取数据的哈希。 */
        std::uint64_t ServerInputHash{InitialHash};
        /** @brief 客户端读取数据的哈希。 */
        std::uint64_t ClientOutputHash{InitialHash};
        /** @brief 客户端已等待写方向关闭请求返回。 */
        bool ClientFinSubmitted{false};
        /** @brief 客户端终止排空已成功返回。 */
        bool ClientFinDrained{false};
        /** @brief 服务端读取到对端 EOF。 */
        bool ServerPeerEof{false};
        /** @brief 服务端已等待写方向关闭请求返回。 */
        bool ServerFinSubmitted{false};
        /** @brief 服务端终止排空已成功返回。 */
        bool ServerFinDrained{false};
        /** @brief 客户端读取到对端 EOF。 */
        bool ClientPeerEof{false};
        /** @brief 客户端关闭后的排空和状态检查均成功。 */
        bool ClientCleanup{false};
        /** @brief 服务端关闭后的排空和状态检查均成功。 */
        bool ServerCleanup{false};
        /** @brief 流任务无错误退出且两端清理成功。 */
        bool NaturalExit{false};

        /**
         * @brief 检查此流是否完成要求的传输量和关闭流程。
         * @param ExpectedBytes 本轮要求每条流双向传输的字节数。
         * @return 字节数、哈希、部分 I/O、关闭和清理条件均满足时为 true，否则为 false。
         */
        [[nodiscard]] auto Valid(std::size_t ExpectedBytes) const
            -> bool
        {
            return Errors == 0 && CompletionSignals == 1 && Sent == ExpectedBytes &&
                Received == ExpectedBytes && ServerInputBytes == ExpectedBytes && PartialIo > 0 &&
                ExpectedInputHash == ServerInputHash && ExpectedInputHash == ClientOutputHash &&
                ClientFinSubmitted && ClientFinDrained && ServerPeerEof && ServerFinSubmitted &&
                ServerFinDrained && ClientPeerEof && ClientCleanup && ServerCleanup && NaturalExit;
        }
    };

    /** @brief 保存一轮多流运行结果及会话清理状态。 */
    struct MuxRoundResult final
    {
        /** @brief 从零开始的轮次。 */
        std::size_t Round{0};
        /** @brief 本轮请求的流数量。 */
        std::size_t LaneCount{0};
        /** @brief 是否按流索引升序启动。 */
        bool ForwardOrder{true};
        /** @brief 本轮要求每条流双向传输的字节数。 */
        std::size_t BytesPerLane{0};
        /** @brief 按流索引保存的结果。 */
        std::array<MuxLaneResult, MaxLaneCount> Lanes{};
        /** @brief 对应流任务是否已经启动。 */
        std::array<bool, MaxLaneCount> LaneSpawned{};
        /** @brief 是否收到对应流的结束通知。 */
        std::array<bool, MaxLaneCount> LaneReceived{};
        /** @brief 本轮累计的部分 I/O 次数。 */
        std::size_t PartialIo{0};
        /** @brief 本轮累计的错误次数。 */
        std::size_t Errors{0};
        /** @brief 客户端会话关闭和流清理是否成功。 */
        bool ClientSessionCleanup{false};
        /** @brief 服务端会话关闭和流清理是否成功。 */
        bool ServerSessionCleanup{false};
        /** @brief 本轮各流无错误完成且会话清理成功。 */
        bool NaturalExit{false};

        /**
         * @brief 检查轮次、流结果及会话清理条件。
         * @return 流数量受支持且各项检查均通过时为 true，否则为 false。
         */
        [[nodiscard]] auto Valid() const
            -> bool
        {
            if (Errors != 0 || PartialIo == 0 || !ClientSessionCleanup || !ServerSessionCleanup ||
                !NaturalExit || (LaneCount != 1 && LaneCount != 2 && LaneCount != 4))
            {
                return false;
            }
            for (std::size_t Index = 0; Index < LaneCount; ++Index)
            {
                if (!LaneSpawned[Index] || !LaneReceived[Index] || !Lanes[Index].Valid(BytesPerLane))
                {
                    return false;
                }
            }
            return true;
        }
    };

    /** @brief 配置每条流的数据量、缓冲大小和传输分片。 */
    struct LaneInput final
    {
        /** @brief 每条流需传输的总字节数。 */
        std::size_t Total{TotalBytes};
        /** @brief 读写缓冲的字节数。 */
        std::size_t Block{BlockSize};
        /** @brief 底层传输单次分片的最大字节数。 */
        std::size_t Fragment{FragmentBytes};
    };

    /** @brief 配置一轮多路复用传输和结果收集。 */
    struct RoundRequest final
    {
        /** @brief 每条流的传输参数。 */
        LaneInput Input{};
        /** @brief 从零开始的轮次。 */
        std::size_t Round{0};
        /** @brief 请求启动的流数量。 */
        std::size_t LaneCount{1};
        /** @brief 是否按流索引升序启动。 */
        bool ForwardOrder{true};
        /** @brief 是否先启动服务端接收任务。 */
        bool ServerFirst{true};
        /** @brief 预期输入哈希；运行轮次时重新计算。 */
        std::uint64_t ExpectedInputHash{InitialHash};
        /** @brief 运行期间的结果指针，由 RunRound 设置。 */
        MuxRoundResult* Result{nullptr};
    };

    /**
     * @brief 驱动一轮多流传输并收集结果。
     * @param Request 按值接收的轮次配置；内部重设预期哈希和结果指针。
     * @return 轮次观察结果；协程异常会计入错误次数。
     */
    [[nodiscard]] auto RunRound(RoundRequest Request)
        -> MuxRoundResult;

    /**
     * @brief 输出一轮及各流的观察结果。
     * @param Result 待输出的结果；流数量不得超过 MaxLaneCount。
     */
    auto PrintRound(const MuxRoundResult& Result)
        -> void;
} // namespace TransferPerfMux
