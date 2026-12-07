/**
 * @file Random.hpp
 * @brief CSPRNG 字节填充与显式失败结果。
 */
#pragma once

#include <Prism/Infra/Crypto/Operation.hpp>

#include <openssl/err.h>
#include <openssl/mem.h>
#include <openssl/rand.h>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <span>
#include <utility>

namespace Prism::Crypto
{
    namespace Detail
    {
        /**
         * @brief 使用给定随机源填充输出。
         * @tparam Source 随机源的可调用类型。
         * @param Data 调用期间借用的可写缓冲。
         * @param SourceFn 同步调用且不抛异常的随机源；返回 1 表示成功。
         * @return 空缓冲或填充成功时返回成功状态；长度非法或随机源失败时返回错误。
         * @note 长度非法不写输出；随机源返回失败时擦除输出并记录错误队列末项（可能为零）。
         */
        template <typename Source>
        [[nodiscard]] inline auto FillRandomWith(const std::span<std::uint8_t> Data, Source&& SourceFn)
            -> std::expected<void, Fault::Failure>
        {
            if (Data.empty())
            {
                return {};
            }
            if (Data.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)()))
            {
                return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument, {}});
            }
            ERR_clear_error();
            if (SourceFn(Data.data(), static_cast<int>(Data.size())) != 1)
            {
                const auto Failure = NativeFailure(Fault::Code::CryptoError);
                OPENSSL_cleanse(Data.data(), Data.size());
                return std::unexpected(Failure);
            }
            return {};
        }
    } // namespace Detail

    /**
     * @brief 使用默认 CSPRNG 填充调用者缓冲区。
     * @param Data 调用期间借用的可写缓冲；长度不得超过 int 最大值。
     * @return 成功无值；长度无效或随机源失败时返回错误，失败后不得使用输出。
     * @details 长度无效不写输出，随机失败擦除输出。
     */
    [[nodiscard]] inline auto FillRandom(const std::span<std::uint8_t> Data)
        -> std::expected<void, Fault::Failure>
    {
        const auto RandBytes = [](std::uint8_t* Bytes, const int Size) -> int
        { return RAND_bytes(Bytes, Size); };
        return Detail::FillRandomWith(Data, RandBytes);
    }

    /**
     * @brief 使用注入随机源填充调用者缓冲区。
     * @tparam Source 随机源的可调用类型。
     * @param Data 调用期间借用的可写缓冲；长度不得超过 int 最大值。
     * @param SourceFn 同步调用且不抛异常的 RAND_bytes 签名随机源，返回 1 才表示成功。
     * @return 空缓冲或填充成功时无值；随机失败返回 CryptoError，长度非法返回 InvalidArgument。
     * @details 长度无效不写输出，随机失败擦除输出。
     */
    template <typename Source>
    [[nodiscard]] inline auto FillRandom(const std::span<std::uint8_t> Data, Source&& SourceFn)
        -> std::expected<void, Fault::Failure>
    {
        return Detail::FillRandomWith(Data, std::forward<Source>(SourceFn));
    }
} // namespace Prism::Crypto
