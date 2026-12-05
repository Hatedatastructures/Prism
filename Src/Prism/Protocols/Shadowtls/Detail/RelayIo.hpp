/**
 * @file RelayIo.hpp
 * @brief ShadowTLS relay 对载体数据面的独占借用。
 * @details 析构时先归还底层借用。
 */
#pragma once

#include <Prism/Transport/ByteStream.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <memory>
#include <span>
#include <utility>

namespace Prism::Shadowtls::Detail
{
    /**
     * @brief 持有连接与可选底层直通流，提供中继数据面。
     * @tparam Connection 管理协议读写和借用状态的连接类型。
     * @details 析构后允许连接再次借出。
     */
    template <class Connection>
    class RelayIo final : public Prism::Transport::ByteStream
    {
    public:
        /**
         * @brief 接收连接和底层直通流的所有权。
         * @param Owner 非空的连接共享 owner。
         * @param Inner 可为空的底层直通流。
         */
        RelayIo(std::shared_ptr<Connection> Owner,
                              std::unique_ptr<Prism::Transport::ByteStream> Inner) noexcept
            : Owner_(std::move(Owner)), Inner_(std::move(Inner))
        {
        }

        /** @brief 先释放底层直通流，再归还连接的借用标志。 */
        ~RelayIo() override
        {
            Inner_.reset();
            Owner_->RelayBorrowed_ = false;
        }

        /**
         * @brief 读取部分协议明文。
         * @param[out] Buffer 接收明文，须保持有效至协程结束。
         * @return 等待读取结束，交付字节数和失败信息。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> boost::asio::awaitable<Prism::IoResult> override
        {
            co_return co_await Owner_->ReadPartial(Buffer, Inner_.get());
        }

        /**
         * @brief 写入部分协议明文。
         * @param Buffer 待写明文，须保持有效且不变至协程结束。
         * @return 等待写入结束，交付字节数和失败信息。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> boost::asio::awaitable<Prism::IoResult> override
        {
            co_return co_await Owner_->WritePartial(Buffer, Inner_.get());
        }

        /**
         * @brief 向底层或连接提交写半关闭。
         * @return 等待半关闭结果；失败时返回底层错误。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> boost::asio::awaitable<ControlResult> override
        {
            if (Inner_)
                co_return co_await Inner_->ShutdownWrite();
            co_return co_await Owner_->WriteShutdown();
        }

        /**
         * @brief 获取连接使用的执行器。
         * @return 连接执行器的副本。
         */
        [[nodiscard]] auto Executor() const
            -> boost::asio::any_io_executor override
        {
            return Owner_->Executor();
        }

    private:
        /** @brief 持有协议连接至中继适配器销毁。 */
        std::shared_ptr<Connection> Owner_;
        /** @brief 独占持有的可选底层直通流。 */
        std::unique_ptr<Prism::Transport::ByteStream> Inner_;
    };
} // namespace Prism::Shadowtls::Detail
