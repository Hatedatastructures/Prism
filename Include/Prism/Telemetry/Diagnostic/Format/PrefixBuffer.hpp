/**
 * @file PrefixBuffer.hpp
 * @brief Worker/Session 固定前缀缓存。
 */
#pragma once

#include <Prism/Infra/Support/EntityId.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace Prism::Diagnose
{

    /**
     * @brief 按 Worker、Session 顺序保存人类日志前缀的固定容量缓存。
     * @details 派生身份时重建，读取时不分配。
     */
    class PrefixBuf final
    {
    public:
        /**
         * @brief 获取缓存的人类可读前缀。
         * @return 借用内部缓冲的视图；对象销毁或赋值覆盖后失效，没有身份时为空。
         */
        [[nodiscard]] auto View() const noexcept
            -> std::string_view
        {
            return {Buffer_.data(), Size_};
        }

        /**
         * @brief 获取缓存的 Worker 身份。
         * @return 已设置时返回 WorkerId，否则返回 std::nullopt。
         */
        [[nodiscard]] auto Worker() const noexcept
            -> std::optional<Prism::WorkerId>
        {
            return Worker_;
        }

        /**
         * @brief 获取缓存的 Session 身份。
         * @return 已设置时返回 SessionId，否则返回 std::nullopt。
         */
        [[nodiscard]] auto Session() const noexcept
            -> std::optional<Prism::SessionId>
        {
            return Session_;
        }

        /**
         * @brief 派生带指定 Worker 身份的前缀缓存。
         * @param Value 要设置的 Worker 身份。
         * @return 保留原 Session 身份、更新 Worker 并重建前缀的新缓存。
         */
        [[nodiscard]] auto WithWorker(const Prism::WorkerId Value) const noexcept
            -> PrefixBuf
        {
            auto Result = *this;
            Result.Worker_ = Value;
            Result.Rebuild();
            return Result;
        }

        /**
         * @brief 派生带指定 Session 身份的前缀缓存。
         * @param Value 要设置的 Session 身份。
         * @return 保留原 Worker 身份、更新 Session 并重建前缀的新缓存。
         */
        [[nodiscard]] auto WithSession(const Prism::SessionId Value) const noexcept
            -> PrefixBuf
        {
            auto Result = *this;
            Result.Session_ = Value;
            Result.Rebuild();
            return Result;
        }

    private:
        /**
         * @brief 将一个身份标记和无符号 ID 追加到固定缓冲区。
         * @param Kind 身份类型标记；Worker 使用 W，Session 使用 S，调用方须保证缓冲有足够空间。
         * @param Value 身份 ID，按十进制格式写入。
         * @details 此操作不分配动态内存。
         */
        auto Append(const char Kind, const std::uint64_t Value) noexcept
            -> void;

        /**
         * @brief 根据已设置的身份重建完整前缀。
         * @details 清空后依次追加 Worker 和 Session。
         */
        auto Rebuild() noexcept
            -> void;

        /** @brief 固定容量的 [W<id>][S<id>] 文本缓冲区。 */
        std::array<char, 48> Buffer_{};
        /** @brief Buffer_ 中有效前缀的字节数。 */
        std::size_t Size_{0U};
        /** @brief 可选的 Worker 身份。 */
        std::optional<Prism::WorkerId> Worker_;
        /** @brief 可选的 Session 身份。 */
        std::optional<Prism::SessionId> Session_;
    };

} // namespace Prism::Diagnose
