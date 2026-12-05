/**
 * @file Error.hpp
 * @brief 协议错误枚举及 Boost.System 分类。
 * @details Fault 边界提供到领域错误的转换。
 */

#pragma once

#include <boost/system/error_category.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <cstddef>
#include <string>
#include <expected>
#include <system_error>
#include <type_traits>

namespace Prism
{

    /** @brief 协议、传输和密码学操作的错误分类。 */
    enum class Error
    {
        /** @brief 无错误。 */
        None = 0,
        /** @brief 缓冲区不足，需要更多数据（增量解析）。 */
        NeedMore,
        /** @brief 输入提前结束，无法取得所需数据。 */
        UnexpectedEof,
        /** @brief 数据长度非法（超长 / 超短）。 */
        BadLength,
        /** @brief 协议魔数 / 版本不匹配。 */
        BadMagic,
        /** @brief 认证失败（口令 / UUID / 握手校验）。 */
        BadAuth,
        /** @brief 消息语义非法（枚举值越界 / 标志位冲突）。 */
        BadMessage = 9,
        /** @brief 目标地址非法（地址族 / 解析失败）。 */
        BadAddress,
        /** @brief 流未打开即执行读写。 */
        NotOpen,
        /** @brief 操作被取消。 */
        Canceled,
        /** @brief 读写超时。 */
        Timeout,
        /** @brief 写入操作遇到 broken pipe。 */
        BrokenPipe,
        /** @brief 协议内部状态机错误。 */
        ProtocolError,
        /** @brief 密钥派生失败（KDF 参数非法）。 */
        KdfError,
        /** @brief 不支持的特性（加密套件 / 命令类型）。 */
        Unsupported,
        /** @brief I/O 错误（底层传输失败）。 */
        IoError,
        /** @brief 密码学操作失败。 */
        CryptoError,
    };

    namespace Detail
    {
        /** @brief 为 Boost.System 提供 Prism 协议错误分类。 */
        class ProtocolCategory final : public boost::system::error_category
        {
        public:
            /**
             * @brief 获取协议错误分类名称。
             * @return 指向静态分类名称的指针。
             */
            [[nodiscard]] auto name() const noexcept
                -> const char* override
            {
                return "prism.protocol";
            }

            /**
             * @brief 获取协议错误对应的消息。
             * @param ErrorValue 协议错误整数值。
             * @return 消息副本；未知值返回 unknown Protocol Error。
             */
            [[nodiscard]] auto message(int ErrorValue) const
                -> std::string override;
        };
    } // namespace Detail

    /**
     * @brief 获取协议错误分类单例。
     * @return 分类单例的常量引用，有效至静态析构。
     */
    [[nodiscard]] inline auto ErrorCategory() noexcept
        -> const boost::system::error_category&
    {
        static const Detail::ProtocolCategory Category;
        return Category;
    }

    /**
     * @brief 构造协议错误码（Beast 风格：make_error_code 重载支持）
     * @param ErrorValue 协议错误枚举值
     * @return 对应的 boost::system::error_code
     */
    [[nodiscard]] inline auto make_error_code(Error ErrorValue) noexcept
        -> boost::system::error_code
    {
        return {static_cast<int>(ErrorValue), ErrorCategory()};
    }

    /** @brief 协议错误码别名（协程返回值常用）。 */
    using ProtocolEc = boost::system::error_code;

} // namespace Prism

/** @brief 使 Prism 错误枚举可转换为标准错误码。 */
template <>
struct std::is_error_code_enum<Prism::Error> : std::true_type
{
};

namespace boost::system
{
    /** @brief 使 Prism 错误枚举可转换为 Boost 错误码。 */
    template <>
    struct is_error_code_enum<Prism::Error> : std::true_type
    {
    };
} // namespace boost::system

namespace Prism
{
    /**
     * @brief 比较结果中的错误与指定错误码。
     * @tparam T 成功值类型。
     * @param Expected 待比较的结果。
     * @param ErrorCode 待比较的错误码。
     * @return 结果为失败且错误码相等时返回 true，否则返回 false。
     */
    template <typename T>
    [[nodiscard]] auto operator==(const std::expected<T, Error>& Expected, Error ErrorCode)
        -> bool
    {
        return !Expected.has_value() && Expected.error() == ErrorCode;
    }

    /**
     * @brief 检查结果中的错误是否不同于指定错误码。
     * @tparam T 成功值类型。
     * @param Expected 待比较的结果。
     * @param ErrorCode 待比较的错误码。
     * @return 结果为成功或错误码不同时返回 true，否则返回 false。
     */
    template <typename T>
    [[nodiscard]] auto operator!=(const std::expected<T, Error>& Expected, Error ErrorCode)
        -> bool
    {
        return !(Expected == ErrorCode);
    }

    /**
     * @brief 比较指定错误码与结果中的错误。
     * @tparam T 成功值类型。
     * @param ErrorCode 待比较的错误码。
     * @param Expected 待比较的结果。
     * @return 结果为失败且错误码相等时返回 true，否则返回 false。
     */
    template <typename T>
    [[nodiscard]] auto operator==(Error ErrorCode, const std::expected<T, Error>& Expected)
        -> bool
    {
        return Expected == ErrorCode;
    }

    /**
     * @brief 检查指定错误码是否不同于结果中的错误。
     * @tparam T 成功值类型。
     * @param ErrorCode 待比较的错误码。
     * @param Expected 待比较的结果。
     * @return 结果为成功或错误码不同时返回 true，否则返回 false。
     */
    template <typename T>
    [[nodiscard]] auto operator!=(Error ErrorCode, const std::expected<T, Error>& Expected)
        -> bool
    {
        return !(Expected == ErrorCode);
    }

    // g++-13 的 std::operator==(const expected<_Tp,_Er>&, const _Up&) 约束过松，
    // 会与上方模板重载共同入围导致歧义（GCC 16 的约束已修复不受影响）。
    // 非模板精确重载在重载决议中必胜模板，跨编译器确定性地消除歧义。
    // 当前测试断言使用的值类型均为 std::size_t（Parse*/Decode*/Read* 的已消费字节数）；
    // 若未来引入其他 T 值，需照此追加对应实例。
    /**
     * @brief 比较 size_t 结果中的错误与指定错误码。
     * @param Expected 待比较的结果。
     * @param ErrorCode 待比较的错误码。
     * @return 结果为失败且错误码相等时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto operator==(const std::expected<std::size_t, Error>& Expected,
                                         Error ErrorCode) noexcept
        -> bool
    {
        return !Expected.has_value() && Expected.error() == ErrorCode;
    }

    /**
     * @brief 检查 size_t 结果中的错误是否不同于指定错误码。
     * @param Expected 待比较的结果。
     * @param ErrorCode 待比较的错误码。
     * @return 结果为成功或错误码不同时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto operator!=(const std::expected<std::size_t, Error>& Expected,
                                         Error ErrorCode) noexcept
        -> bool
    {
        return !(!Expected.has_value() && Expected.error() == ErrorCode);
    }

    /**
     * @brief 比较指定错误码与 size_t 结果中的错误。
     * @param ErrorCode 待比较的错误码。
     * @param Expected 待比较的结果。
     * @return 结果为失败且错误码相等时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto operator==(Error ErrorCode,
                                         const std::expected<std::size_t, Error>& Expected) noexcept
        -> bool
    {
        return !Expected.has_value() && Expected.error() == ErrorCode;
    }

    /**
     * @brief 检查指定错误码是否不同于 size_t 结果中的错误。
     * @param ErrorCode 待比较的错误码。
     * @param Expected 待比较的结果。
     * @return 结果为成功或错误码不同时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto operator!=(Error ErrorCode,
                                         const std::expected<std::size_t, Error>& Expected) noexcept
        -> bool
    {
        return !(!Expected.has_value() && Expected.error() == ErrorCode);
    }
} // namespace Prism
