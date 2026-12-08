/**
 * @file Transport.hpp
 * @brief 提供 Transport 测试共用的有主资源构造与关闭回执。
 */
#pragma once

#include <Prism/Network/Transport/Stream/ReplayIo.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <exception>
#include <memory>
#include <stdexcept>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>

namespace Prism::Testing
{
    /**
     * @brief 分别保留 Close 与 Drain 的原始结果，不折叠主错误。
     */
    struct FixtureCloseReceipt final
    {
        /** @brief 关闭请求的原始结果。 */
        Prism::IoTransport::ControlResult Close;
        /** @brief 活动排空的原始结果。 */
        Prism::IoTransport::ControlResult Drain;

        /**
         * @brief 判断关闭和排空是否均成功。
         * @return 两项均成功返回 true，否则返回 false。
         */
        [[nodiscard]] auto Succeeded() const noexcept
            -> bool
        {
            return Close.has_value() && Drain.has_value();
        }
    };

    /**
     * @brief 在测试报告中分别验证 Close 与 Drain，并显示原始错误原因。
     * @param Receipt 同一 owner 上真实取得的 Close 与 Drain 回执。
     */
    inline auto ExpectFixtureCloseReceipt(const FixtureCloseReceipt& Receipt)
        -> void
    {
        if (!Receipt.Close)
        {
            ADD_FAILURE() << "Close failed: code=" << static_cast<unsigned>(Receipt.Close.error().Code)
                          << ", native=" << Receipt.Close.error().Native.category().name() << ":"
                          << Receipt.Close.error().Native.value();
        }
        if (!Receipt.Drain)
        {
            ADD_FAILURE() << "Drain failed: code=" << static_cast<unsigned>(Receipt.Drain.error().Code)
                          << ", native=" << Receipt.Drain.error().Native.category().name() << ":"
                          << Receipt.Drain.error().Native.value();
        }
    }

    /**
     * @brief 请求关闭载体并等待其活动排空。
     * @param Carrier 非空关闭 owner，须在其执行域调用；本协程持有它直至完成。
     * @return 独立返回 Close 与 Drain 结果；关闭失败时仍等待 Drain，保留两种原因。
     * @note 取消和半关闭由调用方按场景发起；本函数仅执行最终 Close。
     */
    inline auto CloseFixture(std::shared_ptr<Prism::IoTransport> Carrier)
        -> boost::asio::awaitable<FixtureCloseReceipt>
    {
        const auto Close = Carrier->Close();
        const auto Drain = co_await Carrier->Activity()->Drain();
        co_return FixtureCloseReceipt{Close, Drain};
    }

    /**
     * @brief 等待已经发起关闭的实际 owner 完成活动退栈。
     * @param Carrier 非空关闭 owner；本协程持有它直至完成。
     * @return Drain 的原始 ControlResult。
     */
    inline auto DrainFixture(std::shared_ptr<Prism::IoTransport> Carrier)
        -> boost::asio::awaitable<Prism::IoTransport::ControlResult>
    {
        co_return co_await Carrier->Activity()->Drain();
    }

    /**
     * @brief 重启已自然跑空的测试 executor，等待已关闭 owner 的活动退栈。
     * @param Context 承载 Carrier 固定 executor 的测试 io_context。
     * @param Carrier 调用方持有的关闭 owner。
     * @return Drain 的原始 ControlResult；异常仍传播。
     */
    inline auto DriveDrain(boost::asio::io_context& Context, std::shared_ptr<Prism::IoTransport> Carrier)
        -> Prism::IoTransport::ControlResult
    {
        Context.restart();
        std::exception_ptr Fatal;
        bool Completed = false;
        Prism::IoTransport::ControlResult Result;
        boost::asio::co_spawn(Context, DrainFixture(std::move(Carrier)),
            [&Fatal, &Completed, &Result](std::exception_ptr Error, Prism::IoTransport::ControlResult Value)
            {
                Fatal = std::move(Error);
                Result = std::move(Value);
                Completed = true;
            });
        Context.run();
        if (Fatal)
            std::rethrow_exception(Fatal);
        if (!Completed)
            throw std::logic_error("Transport fixture drain did not complete");
        return Result;
    }

    /**
     * @brief 重启已自然跑空的测试 executor，执行有主 owner 的关闭与完整 Drain。
     * @param Context 承载 Carrier 固定 executor 的测试 io_context。
     * @param Carrier 调用方持有的实际关闭 owner。
     * @return 独立返回 Close 与 Drain 的真实结果。
     * @note 只用于测试协程外；异常仍传播，未交付完成回执视为测试 harness 错误。
     */
    inline auto DriveClose(boost::asio::io_context& Context, std::shared_ptr<Prism::IoTransport> Carrier)
        -> FixtureCloseReceipt
    {
        Context.restart();
        std::exception_ptr Fatal;
        bool Completed = false;
        FixtureCloseReceipt Result;
        boost::asio::co_spawn(Context, CloseFixture(std::move(Carrier)),
            [&Fatal, &Completed, &Result](std::exception_ptr Error, FixtureCloseReceipt Value)
            {
                Fatal = std::move(Error);
                Result = std::move(Value);
                Completed = true;
            });
        Context.run();
        if (Fatal)
            std::rethrow_exception(Fatal);
        if (!Completed)
            throw std::logic_error("Transport fixture close did not complete");
        return Result;
    }

    /**
     * @brief 一对仅含 shared owner 的 MemStream 端点。
     * @details 借用端点时须保持所有者有效。
     */
    struct OwnedTransportPair final
    {
        /** @brief 第一端点的共享所有者。 */
        std::shared_ptr<Prism::MemStream> FirstOwner;
        /** @brief 第二端点的共享所有者。 */
        std::shared_ptr<Prism::MemStream> SecondOwner;
    };

    /**
     * @brief 在给定 executor 上建立具备明确 shared owner 的双端 MemStream。
     * @param Executor 用于创建两端共享 strand 的执行器。
     * @return 持有两个端点的共享所有者。
     */
    [[nodiscard]] inline auto MakeOwnedTransportPair(boost::asio::any_io_executor Executor)
        -> OwnedTransportPair
    {
        auto [First, Second] = Prism::MakeMemoryPair(std::move(Executor));
        auto FirstOwner = std::make_shared<Prism::MemStream>(std::move(First));
        auto SecondOwner = std::make_shared<Prism::MemStream>(std::move(Second));
        return {std::move(FirstOwner), std::move(SecondOwner)};
    }

    /**
     * @brief 为单个测试操作创建独立的有界字节池。
     * @return 单块 64 KiB、最多 64 块的共享字节池。
     */
    [[nodiscard]] inline auto MakeTransportBytes()
        -> std::shared_ptr<Memory::BytePool>
    {
        return std::make_shared<Memory::BytePool>(Memory::BytePoolOptions{64U * 1024U, 64});
    }
} // namespace Prism::Testing
