/**
 * @file RecFake.hpp
 * @brief ShadowTLS 记录终态测试的脚本载体。
 */
#pragma once

#include <Prism/Contract/Io/CarrAct.hpp>

#include <Prism/Contract/Io/IoResult.hpp>

#include <Prism/Foundation/Error.hpp>

#include <Prism/Foundation/Fault/Failure.hpp>

#include <Prism/Protocols/Shadowtls/Types.hpp>

#include <Prism/Protocols/Shadowtls/Detail/CarrWire.hpp>

#include <Prism/Protocols/Shadowtls/Detail/Hello.hpp>

#include <Prism/Protocols/Shadowtls/Detail/Conn.hpp>

#include <Prism/Transport/IoCarrier.hpp>

#include "../../../Transport/Core/LeaseProbe.hpp"

#include <boost/asio/awaitable.hpp>

#include <boost/asio/co_spawn.hpp>

#include <boost/asio/io_context.hpp>

#include <algorithm>

#include <array>

#include <cstddef>

#include <cstdint>

#include <exception>

#include <memory>

#include <optional>

#include <span>

#include <string>

#include <system_error>

#include <utility>

#include <vector>

#include <gtest/gtest.h>


namespace
{
    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;
    /** @brief ShadowTLS 协议命名空间别名。 */
    namespace Shadowtls = Prism::Shadowtls;
    /** @brief ShadowTLS 私有实现命名空间别名。 */
    namespace Detail = Prism::Shadowtls::Detail;

    /** @brief 按顺序交付测试字节，并在最后一次非空读取附带指定结果。 */
    class RecFake final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建按脚本交付 wire 和终态的测试载体。
         * @param Executor 按值接收的完成投递执行器。
         * @param Wire 按值接收的完整脚本 wire。
         * @param Terminal 最后一段非空读取携带的终态。
         */
        RecFake(
            ExecutorType Executor,
            std::vector<std::byte> Wire,
            Prism::Fault::Failure Terminal)
            : Prism::IoCarrier(Executor), Executor_(std::move(Executor)),
              Wire_(std::move(Wire)), Terminal_(Terminal)
        {
        }

        /**
         * @brief 查询读取启动次数。
         * @return 包括耗尽后 WouldBlock 在内的 StartRead 次数。
         */
        [[nodiscard]] auto ReadCount() const noexcept
            -> std::size_t
        {
            return ReadCount_;
        }

        /**
         * @brief 查询关闭请求次数。
         * @return OnClose 的调用次数。
         */
        [[nodiscard]] auto CloseCount() const noexcept
            -> std::size_t
        {
            return CloseCount_;
        }

        /**
         * @brief 获取异步完成使用的执行器。
         * @return 构造时保存的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

    protected:
        /**
         * @brief 交付下一段 wire 或耗尽后的 WouldBlock。
         * @param Buffer 本次调用期间可写的调用方缓冲。
         * @param Handler 接收读取字节数和终态的完成处理器。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++ReadCount_;
            if (Offset_ == Wire_.size())
            {
                Prism::IoCarrier::PostResult(
                    Executor_, std::move(Handler), {0, {Prism::Fault::Code::WouldBlock}});
                return;
            }
            const auto Count = (std::min)(Buffer.size(), Wire_.size() - Offset_);
            std::copy_n(
                Wire_.begin() + static_cast<std::ptrdiff_t>(Offset_), Count, Buffer.begin());
            Offset_ += Count;
            Prism::Fault::Failure Failure;
            if (Offset_ == Wire_.size())
            {
                Failure = Terminal_;
            }
            Prism::IoCarrier::PostResult(
                Executor_, std::move(Handler), {Count, Failure});
        }

        /**
         * @brief 丢弃写入内容并报告完整写入。
         * @param Buffer 本次调用期间借用的待写入字节。
         * @param Handler 接收完整写入结果的处理器。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(
                Executor_, std::move(Handler), {Buffer.size(), {}});
        }

        /**
         * @brief 投递一次成功的写半关闭结果。
         * @param Handler 接收成功结果的完成处理器。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), {});
        }

        /**
         * @brief 记录关闭请求。
         * @return 始终返回成功回执。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            ++CloseCount_;
            return {};
        }

        /**
         * @brief 接受取消而不改变脚本状态。
         * @return 始终返回成功回执。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 完成投递使用的执行器。 */
        ExecutorType Executor_;
        /** @brief 按偏移顺序交付的完整脚本 wire。 */
        std::vector<std::byte> Wire_;
        /** @brief 最后一段非空读取携带的终态。 */
        Prism::Fault::Failure Terminal_;
        /** @brief 下一段读取在 Wire_ 中的起始偏移。 */
        std::size_t Offset_{0};
        /** @brief StartRead 的调用次数。 */
        std::size_t ReadCount_{0};
        /** @brief OnClose 的调用次数。 */
        std::size_t CloseCount_{0};
    };
} // namespace
