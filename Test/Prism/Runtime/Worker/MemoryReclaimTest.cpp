/** @file MemoryReclaimTest.cpp @brief worker 空闲池采样与执行域所有权验证。 */
#include <Prism/Foundation/Executor/ContextOwner.hpp>
#include <Prism/Runtime/Worker.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <cstddef>
#include <exception>
#include <memory>
#include <memory_resource>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    TEST(WorkerMemoryReclaim, QueuedSamplingDoesNotKeepStoppedWorkerAlive)
    {
        auto Storage = std::make_shared<Prism::Executor::ClosingStorage>();
        std::weak_ptr<Prism::Executor::ContextOwner> Weak;
        {
            Prism::Runtime::Worker Worker(Prism::Runtime::Worker::Options{.Storage = Storage});
            Weak = Worker.Resources().Execution;
            auto* Buffer = Worker.Resources().MemoryResource->allocate(32U);
            Worker.Resources().MemoryResource->deallocate(Buffer, 32U);
            Worker.RequestReclaimIdle();
            Worker.Stop();
        }
        EXPECT_TRUE(Weak.expired());
        EXPECT_EQ(Storage->Pending(), 0);
    }

    auto RunMemoryReclaim(Prism::Runtime::Worker& Worker) -> Net::awaitable<void>
    {
        auto& Resources = Worker.Resources();
        {
            std::pmr::vector<std::byte> Buffer(Resources.MemoryResource);
            Buffer.assign(4096U, std::byte{0x42});
            for (int Sample = 0; Sample < 8; ++Sample)
            {
                Worker.RequestReclaimIdle();
                co_await Net::post(Worker.Executor(), Net::use_awaitable);
            }
            EXPECT_EQ(Buffer.front(), std::byte{0x42});
            EXPECT_EQ(Buffer.back(), std::byte{0x42});
        }
        for (int Sample = 0; Sample < 6; ++Sample)
        {
            Worker.RequestReclaimIdle();
            co_await Net::post(Worker.Executor(), Net::use_awaitable);
        }
        std::pmr::vector<std::byte> Later(Resources.MemoryResource);
        Later.assign(32U, std::byte{0x17});
        EXPECT_EQ(Later.front(), std::byte{0x17});
    }

    TEST(WorkerMemoryReclaim, LiveLeaseSurvivesSamplingAndPoolRemainsUsable)
    {
        auto Storage = std::make_shared<Prism::Executor::ClosingStorage>();
        std::weak_ptr<Prism::Executor::ContextOwner> Weak;
        {
            Prism::Runtime::Worker Worker(Prism::Runtime::Worker::Options{.Storage = Storage});
            Weak = Worker.Resources().Execution;
            std::exception_ptr Failure;
            Net::co_spawn(Worker.Executor(), RunMemoryReclaim(Worker),
                [&Worker, &Failure](std::exception_ptr Error)
                {
                    Failure = std::move(Error);
                    Worker.Stop();
                });
            Worker.Run();
            EXPECT_FALSE(Failure);
        }
        EXPECT_TRUE(Weak.expired());
        EXPECT_EQ(Storage->Pending(), 0);
    }
} // namespace
