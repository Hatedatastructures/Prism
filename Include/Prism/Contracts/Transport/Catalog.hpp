/**
 * @file Catalog.hpp
 * @brief 类型化 传输 回调目录的最终关闭与退休契约。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>

namespace Prism::Contract
{
    /** @brief 已发布回调及其捕获资源的唯一 owner。 */
    class TransportCatalog
    {
    public:
        /** @brief 销毁目录 owner。 */
        virtual ~TransportCatalog() = default;

        /**
         * @brief 封止新回调准入。
         * @details 在途回调仍在绑定 executor 执行。
         * @note 具体目录 owner 负责最终关闭；本契约没有流方向半关闭。
         */
        virtual auto Close() noexcept
            -> void = 0;

        /**
         * @brief 等待在途回调退栈并释放捕获资源。
         * @return 等待结束后，成功表示资源已释放；失败保留 Code 和 Native，未知资源继续持有。
         * @note 调用者须保活 owner 至返回；取消不会提前释放在执行的回调。
         */
        [[nodiscard]] virtual auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> = 0;

        /**
         * @brief 查询目录是否真实退休。
         * @return 准入已关闭、回调均完成且捕获资源已释放时为 true，否则为 false。
         */
        [[nodiscard]] virtual auto IsRetired() const noexcept
            -> bool = 0;
    };
} // namespace Prism::Contract
