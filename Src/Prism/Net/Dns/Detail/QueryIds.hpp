/** @file QueryIds.hpp @brief DNS 在途 query ID 的有界预约接口。 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>

namespace Prism::Network::Dns
{
    namespace Detail
    {
        struct QueryIdState;
    }

    /**
     * @brief 独占在途 ID；移动转交真实 query owner，析构无分配归还一次。
     * @details 本对象只允许串行访问。
     * @note 各预约可跨线程移动，但须等关联 read、write 和 worker 实际退栈后才归还 ID。
     */
    class QueryIdReservation final
    {
    public:
        /** @brief 创建不持有活动额度或 ID 的空预约。 */
        QueryIdReservation() noexcept = default;

        /** @brief 归还尚持有的 ID 和活动额度。 */
        ~QueryIdReservation() noexcept;

        /**
         * @brief 禁止复制 ID 预约。
         * @param 1 被禁止复制的预约。
         */
        QueryIdReservation(const QueryIdReservation&) = delete;

        /**
         * @brief 禁止复制赋值 ID 预约。
         * @param 1 被禁止复制的预约。
         * @return 此操作已禁用。
         */
        auto operator=(const QueryIdReservation&)
            -> QueryIdReservation& = delete;

        /**
         * @brief 接收另一预约持有的 ID 和额度。
         * @param Other 移交预约的对象。
         */
        QueryIdReservation(QueryIdReservation&& Other) noexcept;

        /**
         * @brief 归还当前预约并接收另一预约。
         * @param Other 移交预约的对象。
         * @return 当前预约对象的引用。
         */
        auto operator=(QueryIdReservation&& Other) noexcept
            -> QueryIdReservation&;

        /**
         * @brief 读取预约的 ID。
         * @return 当前 ID；空预约也返回零，不能据此判断预约是否有效。
         */
        [[nodiscard]] auto Id() const noexcept
            -> std::uint16_t;

        /** @brief 归还预约；重复调用无操作。须先等待关联操作退栈。 */
        auto Release() noexcept
            -> void;

    private:
        friend class QueryIds;
        /**
         * @brief 接管已取得的 ID 和活动额度。
         * @param State 共享持有的 ID 状态。
         * @param Id 已被占用的 16 位 ID。
         */
        QueryIdReservation(std::shared_ptr<Detail::QueryIdState> State, std::uint16_t Id) noexcept;

        /** @brief 共享持有的 ID 状态；为空表示不再持有预约。 */
        std::shared_ptr<Detail::QueryIdState> State_;
        /** @brief 当前预约 ID；空预约也保存零。 */
        std::uint16_t Id_{0};
    };

    /** @brief 单真实上游 owner 的 ID 名字空间；不按进程全局猜测关联。 */
    class QueryIds final
    {
    public:
        /**
         * @brief 冷分配固定 bitmap。
         * @param MaxActive 并发预约上限，必须在 1 到 65536 之间。
         * @throws Exception::Deviant 上限无效时抛出 DNS 配置错误。
         */
        explicit QueryIds(std::size_t MaxActive = 4096);

        /**
         * @brief 禁止复制 ID 池。
         * @param 1 被禁止复制的 ID 池。
         */
        QueryIds(const QueryIds&) = delete;

        /**
         * @brief 禁止复制赋值 ID 池。
         * @param 1 被禁止复制的 ID 池。
         * @return 此操作已禁用。
         */
        auto operator=(const QueryIds&)
            -> QueryIds& = delete;

        /**
         * @brief 使用一次 CSPRNG 的十六个候选取得 ID。
         * @return 成功返回独占预约；额度已满、额度竞争重试或随机候选耗尽时返回资源不可用，
         *         随机数生成失败时返回随机源错误。
         */
        [[nodiscard]] auto TryAcquire()
            -> std::expected<QueryIdReservation, Fault::Failure>;

        /**
         * @brief 读取活动预约数量。
         * @return 当前活动额度数，包括正在选择 ID 的调用。
         */
        [[nodiscard]] auto Active() const noexcept
            -> std::size_t;

    private:
        /** @brief 由 ID 池和活动预约共享的状态。 */
        std::shared_ptr<Detail::QueryIdState> State_;
    };
} // namespace Prism::Network::Dns
