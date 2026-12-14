/** @file PayloadBudget.hpp
 * @brief 逻辑有效载荷发送前授权与部分成功结算，不计封装和重传。
 */
#pragma once
#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstdint>
#include <expected>
#include <memory>

namespace Prism::Contract
{
    /** @brief 有效载荷传输方向。 */
    enum class PayloadDirection : std::uint8_t
    {
        /** @brief 上传方向。 */
        Upload,
        /** @brief 下载方向。 */
        Download,
    };

    /** @brief 每个调用最多申请一个有界 I/O；包要求完整信用，不允许截断。 */
    struct PayloadRequest final
    {
        /** @brief 本次 I/O 请求的有效载荷字节数。 */
        std::uint64_t Bytes{0};
        /** @brief 本次传输方向。 */
        PayloadDirection Direction{PayloadDirection::Upload};
        /** @brief 为 true 时要求完整的包额度。 */
        bool Datagram{false};
    };

    /** @brief 仅同步原子结算，不访问数据库或关闭连接；最后拥有者保活信用。 */
    class PayloadSettlement
    {
    public:
        /** @brief 销毁结算接口。 */
        virtual ~PayloadSettlement() = default;

        /**
         * @brief 同步结算一次授权及实际传输量。
         * @param Granted 已授权的字节数。
         * @param Transferred 实际成功的字节数，不超过授权量。
         */
        virtual auto Complete(std::uint64_t Granted, std::uint64_t Transferred) noexcept
            -> void = 0;
    };

    /** @brief 可移动的 I/O 授权；有结算 owner 时，未提交按零成功量结算。 */
    class PayPermit final
    {
    public:
        /** @brief 创建零字节空授权。 */
        PayPermit() = default;

        /**
         * @brief 接管授权字节数及可选结算 owner。
         * @param Bytes 授权的有效载荷字节数。
         * @param Owner 结算 owner；空指针表示无需结算。
         */
        PayPermit(std::uint64_t Bytes, std::shared_ptr<PayloadSettlement> Owner = {}) noexcept;

        /**
         * @brief 禁止复制授权。
         * @param 1 被禁止复制的授权。
         */
        PayPermit(const PayPermit&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的授权。
         * @return 此操作已禁用。
         */
        auto operator=(const PayPermit&) -> PayPermit& = delete;

        /**
         * @brief 转移授权和结算责任。
         * @param Other 转移后不再持有授权的对象。
         */
        PayPermit(PayPermit&& Other) noexcept;

        /**
         * @brief 先以零成功量结算当前授权，再接管另一授权。
         * @param Other 待转移的对象；自赋值时保持不变。
         * @return 当前授权对象的引用。
         */
        auto operator=(PayPermit&& Other) noexcept -> PayPermit&;

        /** @brief 有未结算 owner 时，以零成功量结束授权。 */
        ~PayPermit();

        /**
         * @brief 查询当前授权量。
         * @return 尚未结束的授权字节数。
         */
        [[nodiscard]] auto Bytes() const noexcept
            -> std::uint64_t
        {
            return Bytes_;
        }

        /**
         * @brief 结束授权并同步交付实际传输量。
         * @param Transferred 成功传输的字节数；超过授权量时按授权量结算。
         * @details 结算 owner 最多调用一次。
         */
        auto Finish(const std::uint64_t Transferred) noexcept
            -> void;

    private:
        /** @brief 尚未结束的授权字节数。 */
        std::uint64_t Bytes_{0};
        /** @brief 可选的结算 owner。 */
        std::shared_ptr<PayloadSettlement> Owner_;
    };

    /**
     * @brief 跨 worker 授权账户数据面的有效载荷传输。
     * @details 有限流量策略使用持久预约。
     */
    class PayloadBudget
    {
    public:
        /** @brief 销毁有效载荷预算接口。 */
        virtual ~PayloadBudget() = default;

        /**
         * @brief 快速检查当前发布的策略是否存在有效载荷限额或速率限制。
         * @return 存在限额、限速或策略失效时返回 true；当前明确无限制时返回 false。
         */
        [[nodiscard]] virtual auto IsLimited() const noexcept
            -> bool
        {
            return true;
        }

        /**
         * @brief 请求一次 I/O 的有效载荷额度。
         * @param Request 按值接收的字节数、方向和包标记。
         * @return 等待后返回授权；请求无效、不可授权、取消或存储失败时返回错误。
         * @note 等待可取消；字节流可能获得部分授权，包要求完整授权。
         */
        [[nodiscard]] virtual auto Acquire(PayloadRequest Request)
            -> boost::asio::awaitable<std::expected<PayPermit, Fault::Failure>> = 0;
    };

    /** @brief 匿名或无预算对象时为空指针；受限账户缺少账本时返回错误。 */
    using PayloadAccess = std::expected<std::shared_ptr<PayloadBudget>, Fault::Failure>;

    /**
     * @brief 判断传输前是否需要处理账户授权。
     * @param Access 已解析的账户预算或错误。
     * @return 策略异常或当前生效策略有限额/限速时返回 true，无限制时返回 false。
     */
    [[nodiscard]] inline auto RequiresPermit(const PayloadAccess& Access) noexcept
        -> bool
    {
        return !Access || (*Access && (*Access)->IsLimited());
    }

    /**
     * @brief 在发送完整数据报之前取得不可拆分的字节授权。
     * @param Access 同步检查的授权结果，调用期间须保持有效。
     * @param Direction 按代理客户端划分的传输方向。
     * @param Bytes 协议封装前的有效载荷长度。
     * @return 等待到账本授权或错误。持有返回值至发送结束，按实际载荷结算。
     */
    [[nodiscard]] auto ReservePacket(const PayloadAccess& Access, PayloadDirection Direction, std::uint64_t Bytes)
        -> boost::asio::awaitable<std::expected<PayPermit, Fault::Failure>>;
} // namespace Prism::Contract
