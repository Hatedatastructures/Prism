/**
 * @file RecProtect.hpp
 * @brief ShadowTLS application-data 记录 HMAC 链与流保护。
 * @details 提供握手后的认证和记录保护。
 */

#pragma once

#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Shadowtls/Detail/FrameAuth.hpp>
#include <Prism/Protocols/Shadowtls/Types.hpp>

namespace Prism::Shadowtls::Detail
{

    /** @brief 决定记录载荷转换和认证链推进方式。 */
    enum class ProtectionMode : std::uint8_t
    {
        /** @brief 应用数据记录模式。 */
        Application,
        /** @brief 服务端握手 flight 的记录模式。 */
        ServerFlight,
    };

    /** @brief 构造记录保护器的借用输入和模式。 */
    struct RecordProtectionOptions final
    {
        /** @brief 密码，须保持有效至构造结束。 */
        std::string_view Password;
        /** @brief 服务端随机数，须保持有效至构造结束。 */
        std::span<const std::uint8_t> ServerRandom;
        /** @brief 客户端或服务端方向标签。 */
        char Tag{TagClient};
        /** @brief 认证链的种子类型。 */
        RecordSeed ChainSeed{RecordSeed::Directional};
        /** @brief 记录保护模式。 */
        ProtectionMode Mode{ProtectionMode::Application};
    };

    /**
     * @class RecProtect
     * @brief ShadowTLS v3 单方向记录保护器。
     * @details 按所选模式推进记录认证链。
     */
    class RecProtect final
    {
    public:
        /**
         * @brief 创建单方向记录保护器。
         * @param Options 密码、随机数、方向、链种子和保护模式。
         * @details 构造后不保留借用的输入。
         */
        explicit RecProtect(RecordProtectionOptions Options);

        /**
         * @brief 禁止复制记录保护器。
         * @param 1 不允许复制的保护器。
         */
        RecProtect(const RecProtect&) = delete;

        /**
         * @brief 禁止复制赋值记录保护器。
         * @param 1 不允许复制的保护器。
         * @return 此重载已删除，不可调用。
         */
        auto operator=(const RecProtect&)
            -> RecProtect& = delete;

        /**
         * @brief 移交认证链和记录保护状态。
         * @param Other 移交状态后清除密钥并标为无效的保护器。
         */
        RecProtect(RecProtect&& Other) noexcept
            : Chain_(Other.Chain_), ChainValid_(Other.ChainValid_), Direction_(Other.Direction_),
              Key_(Other.Key_), Mode_(Other.Mode_), Valid_(Other.Valid_)
        {
            Other.ClearKey();
            Other.ChainValid_ = false;
            Other.Valid_ = false;
        }

        /**
         * @brief 清除原有密钥并移交记录保护状态。
         * @param Other 移交状态后清除密钥并标为无效的保护器；自身赋值时不变。
         * @return 当前保护器的引用。
         */
        auto operator=(RecProtect&& Other) noexcept
            -> RecProtect&
        {
            if (this == &Other)
            {
                return *this;
            }
            ClearKey();
            Chain_ = Other.Chain_;
            ChainValid_ = Other.ChainValid_;
            Direction_ = Other.Direction_;
            Key_ = Other.Key_;
            Mode_ = Other.Mode_;
            Valid_ = Other.Valid_;
            Other.ClearKey();
            Other.ChainValid_ = false;
            Other.Valid_ = false;
            return *this;
        }

        /** @brief 析构时清除记录转换密钥。 */
        ~RecProtect()
        {
            ClearKey();
        }

        /**
         * @brief 查询保护器是否成功初始化。
         * @return 初始化成功时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsValid() const noexcept
            -> bool
        {
            return Valid_;
        }

        /**
         * @brief 编码一条 application-data 记录。
         * @param Payload 明文载荷。
         * @param[out] Record 输出完整 TLS 记录，失败时为空。
         * @return 成功返回 None；保护器无效或载荷过长时返回错误。
         */
        [[nodiscard]] auto Encode(std::span<const std::uint8_t> Payload, std::vector<std::uint8_t>& Record)
            -> Error
        {
            Record.clear();
            if (!Valid_)
            {
                return Error::IoError;
            }
            if (Payload.size() > MaxTlsPlaintext)
            {
                return Error::BadLength;
            }
            std::vector<std::uint8_t> WirePayload(Payload.begin(), Payload.end());
            if (Mode_ == ProtectionMode::ServerFlight)
            {
                XorSlice(WirePayload, Key_);
            }
            std::array<std::uint8_t, HmacSize> Digest{};
            const auto Err = Chain_.ComputeAndAdvance(WirePayload, Digest);
            if (Err != Error::None)
            {
                return Err;
            }
            // 载荷已并入链状态；ServerFlight 不追加 digest（v3 语义）。
            if (Mode_ != ProtectionMode::ServerFlight)
            {
                SHA1_Update(&Chain_.Inner, Digest.data(), Digest.size());
            }

            Record.resize(TlsHdrsize + HmacSize + WirePayload.size());
            Record[0] = TlsContentApplicationData;
            Record[1] = TlsRecordVersionMajor;
            Record[2] = TlsRecordVersionMinor;
            const auto Length = static_cast<std::uint16_t>(HmacSize + WirePayload.size());
            Record[3] = static_cast<std::uint8_t>(Length >> 8);
            Record[4] = static_cast<std::uint8_t>(Length);
            std::copy(Digest.begin(), Digest.end(), Record.begin() + TlsHdrsize);
            std::copy(WirePayload.begin(), WirePayload.end(), Record.begin() + TlsHdrsize + HmacSize);
            return Error::None;
        }

        /**
         * @brief 将编码后的记录写入调用方缓冲。
         * @param Payload 借用的明文载荷。
         * @param[out] Out 输出缓冲，容量须容纳帧头、认证码和载荷。
         * @return 成功返回 None 和写入字节数；失败返回错误和零。
         */
        [[nodiscard]] auto EncodeInto(std::span<const std::uint8_t> Payload, std::span<std::uint8_t> Out)
            -> std::pair<Error, std::size_t>
        {
            if (!Valid_ || Payload.size() > MaxTlsPlaintext)
            {
                if (Valid_)
                {
                    return {Error::BadLength, 0U};
                }
                return {Error::IoError, 0U};
            }
            const auto Total = TlsHdrsize + HmacSize + Payload.size();
            if (Out.size() < Total)
            {
                return {Error::BadLength, 0U};
            }
            // HMAC 与链推进必须基于 wire 形态：先落字节再 XOR，与 Encode 的两阶段语义一致。
            std::memcpy(Out.data() + TlsHdrsize + HmacSize, Payload.data(), Payload.size());
            const auto WirePayload = Out.subspan(TlsHdrsize + HmacSize, Payload.size());
            if (Mode_ == ProtectionMode::ServerFlight)
            {
                XorSlice(WirePayload, Key_);
            }
            std::array<std::uint8_t, HmacSize> Digest{};
            const auto Err = Chain_.ComputeAndAdvance(WirePayload, Digest);
            if (Err != Error::None)
            {
                return {Err, 0U};
            }
            // 载荷已并入链状态；ServerFlight 不追加 digest（v3 语义）。
            if (Mode_ != ProtectionMode::ServerFlight)
            {
                SHA1_Update(&Chain_.Inner, Digest.data(), Digest.size());
            }
            Out[0] = static_cast<std::uint8_t>(TlsContentApplicationData);
            Out[1] = static_cast<std::uint8_t>(TlsRecordVersionMajor);
            Out[2] = static_cast<std::uint8_t>(TlsRecordVersionMinor);
            const auto Length = static_cast<std::uint16_t>(HmacSize + WirePayload.size());
            Out[3] = static_cast<std::uint8_t>(Length >> 8);
            Out[4] = static_cast<std::uint8_t>(Length);
            std::copy(Digest.begin(), Digest.end(), Out.begin() + TlsHdrsize);
            return {Error::None, Total};
        }

        /**
         * @brief 解码并认证一条完整 application-data 记录。
         * @param Record 输入记录；数据不足时返回 NeedMore。
         * @param[out] Payload 输出明文载荷，失败时为空。
         * @return 成功返回 None，格式或认证失败时返回相应错误。
         * @details 认证失败时不推进 HMAC 链。
         */
        [[nodiscard]] auto Decode(std::span<const std::uint8_t> Record, std::vector<std::uint8_t>& Payload)
            -> Error
        {
            Payload.clear();
            if (!Valid_)
            {
                return Error::IoError;
            }
            if (Record.size() < TlsHdrsize)
            {
                return Error::NeedMore;
            }
            if (Record[0] != TlsContentApplicationData || Record[1] != TlsRecordVersionMajor ||
                Record[2] != TlsRecordVersionMinor)
            {
                return Error::BadMagic;
            }
            const auto Length = (static_cast<std::size_t>(Record[3]) << 8) | Record[4];
            if (Length < HmacSize || Length > HmacSize + MaxTlsPlaintext)
            {
                return Error::BadLength;
            }
            const auto Total = TlsHdrsize + Length;
            if (Record.size() < Total)
            {
                return Error::NeedMore;
            }
            if (Record.size() != Total)
            {
                return Error::BadLength;
            }

            const auto PayloadView = Record.subspan(TlsHdrsize + HmacSize, Length - HmacSize);
            std::array<std::uint8_t, HmacSize> Digest{};
            SHA_CTX Advanced{};
            const auto Err = Chain_.ComputeStaged(PayloadView, Digest, Advanced);
            if (Err != Error::None || CRYPTO_memcmp(Digest.data(), Record.data() + TlsHdrsize, HmacSize) != 0)
            {
                return Error::BadAuth;
            }
            // 验证通过：采纳 staged 载荷推进；ServerFlight 不追加 digest（v3 语义）。
            Chain_.Inner = Advanced;
            if (Mode_ != ProtectionMode::ServerFlight)
            {
                SHA1_Update(&Chain_.Inner, Digest.data(), Digest.size());
            }
            Payload.assign(PayloadView.begin(), PayloadView.end());
            if (Mode_ == ProtectionMode::ServerFlight)
            {
                XorSlice(Payload, Key_);
            }
            return Error::None;
        }

        /**
         * @brief 解码并认证记录，将明文写入调用方缓冲。
         * @param Record 输入的完整记录。
         * @param[out] Out 明文缓冲；容量不足时返回 BadLength。
         * @return 成功返回 None 和明文字节数；失败返回错误和零。
         * @details 认证失败时不推进 HMAC 链。
         */
        [[nodiscard]] auto DecodeInto(std::span<const std::uint8_t> Record, std::span<std::uint8_t> Out)
            -> std::pair<Error, std::size_t>
        {
            if (!Valid_)
            {
                return {Error::IoError, 0U};
            }
            if (Record.size() < TlsHdrsize)
            {
                return {Error::NeedMore, 0U};
            }
            if (Record[0] != TlsContentApplicationData || Record[1] != TlsRecordVersionMajor ||
                Record[2] != TlsRecordVersionMinor)
            {
                return {Error::BadMagic, 0U};
            }
            const auto Length = (static_cast<std::size_t>(Record[3]) << 8) | Record[4];
            if (Length < HmacSize || Length > HmacSize + MaxTlsPlaintext)
            {
                return {Error::BadLength, 0U};
            }
            const auto Total = TlsHdrsize + Length;
            if (Record.size() != Total)
            {
                if (Record.size() < Total)
                {
                    return {Error::NeedMore, 0U};
                }
                return {Error::BadLength, 0U};
            }
            const auto PayloadBytes = Length - HmacSize;
            if (Out.size() < PayloadBytes)
            {
                return {Error::BadLength, 0U};
            }
            const auto PayloadView = Record.subspan(TlsHdrsize + HmacSize, PayloadBytes);
            std::array<std::uint8_t, HmacSize> Digest{};
            // 认证必须先于链推进：ComputeAndAdvance 副作用会推进链，认证失败时链将错位。
            // 因此这里仍用纯 Compute 验证；链推进复用同一份快照语义无损合并——
            // 验证通过后再推进载荷与 digest（等价原语义，成本不变但保持正确序）。
            SHA_CTX Advanced{};
            const auto Err = Chain_.ComputeStaged(PayloadView, Digest, Advanced);
            if (Err != Error::None)
            {
                return {Error::IoError, 0U};
            }
            if (CRYPTO_memcmp(Digest.data(), Record.data() + TlsHdrsize, HmacSize) != 0)
            {
                return {Error::BadAuth, 0U};
            }
            // 验证通过：采纳 staged 载荷推进；ServerFlight 不追加 digest（v3 语义）。
            Chain_.Inner = Advanced;
            if (Mode_ != ProtectionMode::ServerFlight)
            {
                SHA1_Update(&Chain_.Inner, Digest.data(), Digest.size());
            }
            std::memcpy(Out.data(), PayloadView.data(), PayloadBytes);
            if (Mode_ == ProtectionMode::ServerFlight)
            {
                XorSlice(Out.first(PayloadBytes), Key_);
            }
            return {Error::None, PayloadBytes};
        }

    private:
        /** @brief 清除已保存的记录转换密钥。 */
        auto ClearKey() noexcept
            -> void
        {
            OPENSSL_cleanse(Key_.data(), Key_.size());
        }

        /** @brief 手工 HMAC-SHA1 链状态：POD SHA_CTX 值拷贝即可快照/采纳，
         *         消除逐 record 三次 EVP_MD_CTX 深拷贝。Inner 是活跃流（链），
         *         Outer 已预吸 key^opad，出 digest 时只需再吞 inner digest。 */
        struct Sha1Chain final
        {
            /** @brief 已并入种子和记录载荷的内层哈希状态。 */
            SHA_CTX Inner{};
            /** @brief 已并入外层填充的哈希状态。 */
            SHA_CTX Outer{};

            /**
             * @brief 计算认证码并将载荷并入当前链。
             * @param Payload 参与计算并推进链的记录载荷。
             * @param[out] Digest 接收截断后的认证码。
             * @return 当前实现返回 None。
             */
            [[nodiscard]] auto ComputeAndAdvance(std::span<const std::uint8_t> Payload,
                                                 std::array<std::uint8_t, HmacSize>& Digest)
                -> Error
            {
                SHA1_Update(&Inner, Payload.data(), Payload.size());
                SHA_CTX FinalInner = Inner;
                std::array<std::uint8_t, 20> InnerDigest{};
                SHA1_Final(InnerDigest.data(), &FinalInner);
                SHA_CTX FinalOuter = Outer;
                SHA1_Update(&FinalOuter, InnerDigest.data(), InnerDigest.size());
                std::array<std::uint8_t, 20> Full{};
                SHA1_Final(Full.data(), &FinalOuter);
                std::copy_n(Full.begin(), HmacSize, Digest.begin());
                return Error::None;
            }

            /**
             * @brief 在快照上计算认证码，保留推进后的内层状态。
             * @param Payload 参与计算的记录载荷。
             * @param[out] Digest 接收截断后的认证码。
             * @param[out] Advanced 接收并入载荷后的内层哈希状态。
             * @return 当前实现返回 None，不修改原链。
             */
            [[nodiscard]] auto ComputeStaged(std::span<const std::uint8_t> Payload,
                                             std::array<std::uint8_t, HmacSize>& Digest,
                                             SHA_CTX& Advanced) const
                -> Error
            {
                Advanced = Inner;
                SHA1_Update(&Advanced, Payload.data(), Payload.size());
                SHA_CTX FinalInner = Advanced;
                std::array<std::uint8_t, 20> InnerDigest{};
                SHA1_Final(InnerDigest.data(), &FinalInner);
                SHA_CTX FinalOuter = Outer;
                SHA1_Update(&FinalOuter, InnerDigest.data(), InnerDigest.size());
                std::array<std::uint8_t, 20> Full{};
                SHA1_Final(Full.data(), &FinalOuter);
                std::copy_n(Full.begin(), HmacSize, Digest.begin());
                return Error::None;
            }

            /**
             * @brief 采纳已验证的快照并将认证码并入链。
             * @param Advanced 已并入载荷且通过认证的内层状态。
             * @param Digest 要并入链的认证码。
             * @return 当前实现返回 None。
             */
            [[nodiscard]] auto AdoptStaged(SHA_CTX& Advanced, std::span<const std::uint8_t, HmacSize> Digest)
                -> Error
            {
                Inner = Advanced;
                SHA1_Update(&Inner, Digest.data(), Digest.size());
                return Error::None;
            }

            /**
             * @brief 在快照上计算认证码，不推进当前链。
             * @param Payload 参与计算的记录载荷。
             * @param[out] Digest 接收截断后的认证码。
             * @return 当前实现返回 None。
             */
            [[nodiscard]] auto Compute(std::span<const std::uint8_t> Payload,
                                       std::array<std::uint8_t, HmacSize>& Digest) const
                -> Error
            {
                SHA_CTX Snapshot = Inner;
                SHA1_Update(&Snapshot, Payload.data(), Payload.size());
                SHA_CTX FinalInner = Snapshot;
                std::array<std::uint8_t, 20> InnerDigest{};
                SHA1_Final(InnerDigest.data(), &FinalInner);
                SHA_CTX FinalOuter = Outer;
                SHA1_Update(&FinalOuter, InnerDigest.data(), InnerDigest.size());
                std::array<std::uint8_t, 20> Full{};
                SHA1_Final(Full.data(), &FinalOuter);
                std::copy_n(Full.begin(), HmacSize, Digest.begin());
                return Error::None;
            }
        };

        /**
         * @brief 根据配置初始化 HMAC-SHA1 链状态。
         * @param Options 提供密码、随机数及种子模式的借用配置。
         * @param[out] Chain 接收初始化后的链；失败时可能已部分写入。
         * @return 初始化成功为 true，哈希操作失败为 false。
         */
        [[nodiscard]] static auto InitializeChain(const RecordProtectionOptions& Options, Sha1Chain& Chain)
            -> bool;

        /** @brief 当前方向的认证链状态。 */
        Sha1Chain Chain_{};
        /** @brief 认证链是否成功初始化且尚未被移出。 */
        bool ChainValid_{false};
        /** @brief 构造时选择的客户端或服务端方向标签。 */
        char Direction_{TagClient};
        /** @brief 服务端握手 flight 模式使用的记录转换密钥。 */
        std::array<std::uint8_t, 32> Key_{};
        /** @brief 决定记录转换和认证链推进方式的模式。 */
        ProtectionMode Mode_{ProtectionMode::Application};
        /** @brief 保护器是否可用于记录编解码。 */
        bool Valid_{false};
    };

} // namespace Prism::Shadowtls::Detail
