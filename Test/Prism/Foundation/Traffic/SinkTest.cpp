/**
 * @file SinkTest.cpp
 * @brief 验证流量观察的字节增量和终结事件。
 * @details 检查所属标识、方向和失败原因。
 */

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <memory>
#include <utility>

#include <Prism/Foundation/Utility/FlowSink.hpp>

namespace
{

    /** @brief 保存测试期间上报的流量事件。 */
    class RecordingSink final : public Prism::Foundation::FlowSink
    {
    public:
        /**
         * @brief 记录前三个测试流量事件。
         * @param Event 按值接收的事件；数组已满时忽略。
         */
        auto Report(Prism::Foundation::TrafficEvent Event) noexcept
            -> void override
        {
            if (Count_ < Events_.size())
                Events_[Count_++] = Event;
        }

        /**
         * @brief 提供不执行实际退休的测试实现。
         * @param Owner 本测试忽略的退休描述。
         * @return 等待后立即交付成功。
         */
        auto Retire(Prism::Foundation::TrafficRetirement Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            (void)Owner;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /** @brief 保存的测试事件。 */
        std::array<Prism::Foundation::TrafficEvent, 3> Events_{};
        /** @brief 已保存的事件数量。 */
        std::size_t Count_{0};
    };

    /** @brief 检查上传、下载和终结事件的身份与失败原因。 */
    TEST(TrafficSinkContract, ReportsProtocolTraffic)
    {
        auto Sink = std::make_shared<RecordingSink>();
        Prism::Foundation::TrafficObservation Observation{
            Sink,
            Prism::Foundation::TrafficEvent{.Generation = Prism::GenerationId{4},
                                            .Worker = Prism::WorkerId{2},
                                            .Session = Prism::SessionId{9},
                                            .Account = Prism::AccountId{7}}};

        Observation.Transfer(128, Prism::Foundation::TrafficObservation::Direction::Upload);
        Observation.Transfer(256, Prism::Foundation::TrafficObservation::Direction::Download);
        Observation.Complete(Prism::Fault::Failure{Prism::Fault::Code::Timeout});

        ASSERT_EQ(Sink->Count_, 3U);
        EXPECT_EQ(Sink->Events_[0].Kind, Prism::Foundation::TrafficEventKind::Bytes);
        EXPECT_EQ(Sink->Events_[0].Generation, Prism::GenerationId{4});
        EXPECT_EQ(Sink->Events_[0].Worker, Prism::WorkerId{2});
        EXPECT_EQ(Sink->Events_[0].Session, Prism::SessionId{9});
        EXPECT_EQ(Sink->Events_[0].Account, Prism::AccountId{7});
        EXPECT_FALSE(Sink->Events_[0].Failure.Failed());
        EXPECT_EQ(Sink->Events_[0].Up, 128U);
        EXPECT_EQ(Sink->Events_[0].Down, 0U);
        EXPECT_EQ(Sink->Events_[1].Kind, Prism::Foundation::TrafficEventKind::Bytes);
        EXPECT_EQ(Sink->Events_[1].Generation, Prism::GenerationId{4});
        EXPECT_EQ(Sink->Events_[1].Worker, Prism::WorkerId{2});
        EXPECT_EQ(Sink->Events_[1].Session, Prism::SessionId{9});
        EXPECT_EQ(Sink->Events_[1].Account, Prism::AccountId{7});
        EXPECT_EQ(Sink->Events_[1].Up, 0U);
        EXPECT_EQ(Sink->Events_[1].Down, 256U);
        EXPECT_EQ(Sink->Events_[2].Kind, Prism::Foundation::TrafficEventKind::Completed);
        EXPECT_EQ(Sink->Events_[2].Generation, Prism::GenerationId{4});
        EXPECT_EQ(Sink->Events_[2].Worker, Prism::WorkerId{2});
        EXPECT_EQ(Sink->Events_[2].Session, Prism::SessionId{9});
        EXPECT_EQ(Sink->Events_[2].Account, Prism::AccountId{7});
        EXPECT_EQ(Sink->Events_[2].Up, 0U);
        EXPECT_EQ(Sink->Events_[2].Down, 0U);
        EXPECT_EQ(Sink->Events_[2].Failure.Code, Prism::Fault::Code::Timeout);
    }

} // namespace
