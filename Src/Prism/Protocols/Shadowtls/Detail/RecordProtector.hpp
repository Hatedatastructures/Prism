/**
 * @file RecordProtector.hpp
 * @brief ShadowTLS application-data 记录 HMAC 链与流保护
 * @details 拥有 post-handshake 帧 HMAC、KDF、XOR 和有状态记录保护器。
 *          ClientHello/ServerHello 的解析与 SessionId 认证由 ClientHello.hpp
 *          负责。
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
#include <Prism/Protocols/Shadowtls/Types.hpp>

namespace Prism::Shadowtls::Detail
{

    /// 帧 HMAC 输入（password + ServerRandom + tag + payload）
    struct FrameHmacInput
    {
        std::string_view password;                   ///< 密码
        std::span<const std::uint8_t> ServerRandom; ///< 32 字节 Server random
        char tag{'C'};                               ///< 标签（'C' 客户端 / 'S' 服务端）
        std::span<const std::uint8_t> payload;       ///< 载荷
    };

    /// application-data 记录保护模式；模式同时确定 payload XOR 和 digest 链推进规则。
    enum class ProtectionMode : std::uint8_t
    {
        Application,
        ServerFlight,
    };

    /// 记录保护器的构造输入；Password/ServerRandom 只借用至同步构造返回。
    struct RecordProtectionOptions final
    {
        std::string_view Password;
        std::span<const std::uint8_t> ServerRandom;
        char Tag{TagClient};
        RecordSeed ChainSeed{RecordSeed::Directional};
        ProtectionMode Mode{ProtectionMode::Application};
    };

    /**
     * @brief 派生流密钥（对齐 sing v3 Kdf）
     * @param Password 密码
     * @param ServerRandom 32 字节 Server random
     * @return SHA256(password + serverRandom)
     */
    [[nodiscard]] inline auto Kdf(
        std::string_view Password,
        std::span<const std::uint8_t> ServerRandom)
        -> std::array<std::uint8_t, 32>
    {
        if (ServerRandom.size() != TlsRndSize)
        {
            return {};
        }
        SHA256_CTX Context;
        bool Ok = SHA256_Init(&Context) == 1;
        Ok = Ok && SHA256_Update(&Context, Password.data(), Password.size()) == 1;
        Ok = Ok && SHA256_Update(&Context, ServerRandom.data(), ServerRandom.size()) == 1;
        std::array<std::uint8_t, 32> Output{};
        Ok = Ok && SHA256_Final(Output.data(), &Context) == 1;
        if (!Ok)
        {
            return {};
        }
        return Output;
    }

    /**
     * @brief 字节异或（对齐 sing v3 xorSlice，用于流加密）
     * @param Data 待异或数据（原地）
     * @param Key 密钥
     */
    inline auto XorSlice(
        std::span<std::uint8_t> Data,
        std::span<const std::uint8_t> Key) -> void
    {
        if (Key.empty())
        {
            return;
        }
        // ShadowTLS v3 的 Kdf key 固定 32 字节（2 的幂）：模索引可化为位掩码，
        // 并按 8 字节字宽处理主体；逐字节模运算是纯浪费。
        if (Key.size() == 32U)
        {
            std::uint64_t Words[4];
            std::memcpy(Words, Key.data(), sizeof(Words));
            std::size_t Offset = 0;
            while (Offset + 8U <= Data.size())
            {
                std::uint64_t Word;
                std::memcpy(&Word, Data.data() + Offset, 8U);
                Word ^= Words[(Offset / 8U) & 3U];
                std::memcpy(Data.data() + Offset, &Word, 8U);
                Offset += 8U;
            }
            for (; Offset < Data.size(); ++Offset)
            {
                Data[Offset] ^= Key[Offset & 31U];
            }
            return;
        }
        for (std::size_t I = 0; I < Data.size(); ++I)
        {
            Data[I] ^= Key[I % Key.size()];
        }
    }

    /**
     * @brief 计算帧 HMAC（post-handshake 认证）
     * @param Input 输入
     * @return 4 字节 HMAC
     */
    [[nodiscard]] inline auto FrameHmac(const FrameHmacInput &Input)
        -> std::array<std::uint8_t, HmacSize>
    {
        constexpr auto MaxInt = static_cast<std::size_t>((std::numeric_limits<int>::max)());
        if (Input.ServerRandom.size() != TlsRndSize || Input.password.size() > MaxInt ||
            (Input.tag != TagClient && Input.tag != TagServer))
        {
            return {};
        }
        HMAC_CTX *Context = HMAC_CTX_new();
        if (!Context)
        {
            return {};
        }
        bool Ok = HMAC_Init_ex(
                      Context,
                      Input.password.data(),
                      static_cast<int>(Input.password.size()),
                      EVP_sha1(),
                      nullptr) == 1;
        Ok = Ok && HMAC_Update(Context, Input.ServerRandom.data(), Input.ServerRandom.size()) == 1;
        const auto TagByte = static_cast<std::uint8_t>(Input.tag);
        Ok = Ok && HMAC_Update(Context, &TagByte, 1) == 1;
        if (Ok && !Input.payload.empty())
        {
            Ok = HMAC_Update(Context, Input.payload.data(), Input.payload.size()) == 1;
        }
        std::array<std::uint8_t, EVP_MAX_MD_SIZE> md{};
        std::uint32_t MdLen = 0;
        Ok = Ok && HMAC_Final(Context, md.data(), &MdLen) == 1;
        HMAC_CTX_free(Context);
        if (!Ok || MdLen < HmacSize)
        {
            return {};
        }

        std::array<std::uint8_t, HmacSize> Output{};
        std::memcpy(Output.data(), md.data(), HmacSize);
        return Output;
    }

    /**
     * @class RecordProtector
     * @brief ShadowTLS v3 application-data 记录保护器
     * @details 每个方向维护独立的 HMAC 链。链初始状态为
     *          HMAC(password, serverRandom + direction)，每帧先追加明文，
     *          取当前 digest 作为 4 字节认证码，再把该 digest 写回链状态。
     *          这与 sing-shadowtls v3 的 verifiedConn 语义一致。
     */
    class RecordProtector final
    {
    public:
        /**
         * @brief 创建单方向记录保护器
         * @param Options 密码、ServerRandom、方向、链种子和 wire 保护模式
         * @details 构造完成后只保留派生 key 与 HMAC chain；输入字符串和随机数不被保存。
         */
        explicit RecordProtector(RecordProtectionOptions Options);

        RecordProtector(const RecordProtector &) = delete;
        auto operator=(const RecordProtector &) -> RecordProtector & = delete;

        RecordProtector(RecordProtector &&Other) noexcept
            : Chain_(Other.Chain_), ChainValid_(Other.ChainValid_), Direction_(Other.Direction_),
              Key_(Other.Key_), Mode_(Other.Mode_), Valid_(Other.Valid_)
        {
            Other.ClearKey();
            Other.ChainValid_ = false;
            Other.Valid_ = false;
        }

        auto operator=(RecordProtector &&Other) noexcept -> RecordProtector &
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

        ~RecordProtector()
        {
            ClearKey();
        }

        /**
         * @brief 返回保护器是否成功初始化
         */
        [[nodiscard]] auto IsValid() const noexcept -> bool
        {
            return Valid_;
        }

        /**
         * @brief 编码一条 application-data 记录
         * @param Payload 明文载荷
         * @param Record 输出完整 TLS 记录
         * @return 编码结果
         */
        [[nodiscard]] auto Encode(std::span<const std::uint8_t> Payload,
                                  std::vector<std::uint8_t> &Record) -> Error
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
         * @brief 编码直接写入调用方缓冲，消除 wire payload 与 record 两次 vector 复制。
         * @param Payload 明文载荷（借用）；Out 输出缓冲，容量须 >= TlsHdrsize+HmacSize+Payload.size()。
         * @return 写入总字节数；失败为 0 且 HMAC 链不推进。
         */
        [[nodiscard]] auto EncodeInto(std::span<const std::uint8_t> Payload,
                                      std::span<std::uint8_t> Out)
            -> std::pair<Error, std::size_t>
        {
            if (!Valid_ || Payload.size() > MaxTlsPlaintext)
            {
                return {Valid_ ? Error::BadLength : Error::IoError, 0U};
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
         * @brief 解码并认证一条完整 application-data 记录
         * @param Record 输入记录，可为分片缓冲
         * @param Payload 输出明文载荷
         * @return 解码结果；认证失败时不推进 HMAC 链
         */
        [[nodiscard]] auto Decode(std::span<const std::uint8_t> Record,
                                  std::vector<std::uint8_t> &Payload) -> Error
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
         * @brief 解码并认证后直接交付进调用方缓冲，消除整帧 vector 复制。
         * @param Record 输入完整记录（借用）
         * @param Out 输出缓冲；容量不足时返回 BadLength，认证语义与 Decode 一致。
         * @return 交付字节数；认证失败时为 0 且不推进 HMAC 链。
         */
        [[nodiscard]] auto DecodeInto(std::span<const std::uint8_t> Record,
                                      std::span<std::uint8_t> Out)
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
                return {Record.size() < Total ? Error::NeedMore : Error::BadLength, 0U};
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
        auto ClearKey() noexcept -> void
        {
            OPENSSL_cleanse(Key_.data(), Key_.size());
        }

        /** @brief 手工 HMAC-SHA1 链状态：POD SHA_CTX 值拷贝即可快照/采纳，
         *         消除逐 record 三次 EVP_MD_CTX 深拷贝。Inner 是活跃流（链），
         *         Outer 已预吸 key^opad，出 digest 时只需再吞 inner digest。 */
        struct Sha1Chain final
        {
            SHA_CTX Inner{};
            SHA_CTX Outer{};

            /** @brief 计算当前 digest 并同时把载荷并进链（写路径：验证恒成功）。 */
            [[nodiscard]] auto ComputeAndAdvance(std::span<const std::uint8_t> Payload,
                                                 std::array<std::uint8_t, HmacSize> &Digest) -> Error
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

            /** @brief 计算 digest 并把吞入载荷后的流状态写入 Advanced（不改动链）。 */
            [[nodiscard]] auto ComputeStaged(std::span<const std::uint8_t> Payload,
                                             std::array<std::uint8_t, HmacSize> &Digest,
                                             SHA_CTX &Advanced) const -> Error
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

            /** @brief 验证已通过：采纳 staged 状态并补 digest 推进。 */
            [[nodiscard]] auto AdoptStaged(SHA_CTX &Advanced,
                                           std::span<const std::uint8_t, HmacSize> Digest) -> Error
            {
                Inner = Advanced;
                SHA1_Update(&Inner, Digest.data(), Digest.size());
                return Error::None;
            }

            /** @brief 纯快照计算不推进链（调用方自行推进；保留给校验路径）。 */
            [[nodiscard]] auto Compute(std::span<const std::uint8_t> Payload,
                                       std::array<std::uint8_t, HmacSize> &Digest) const -> Error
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

        /** @brief 按 RFC2104/HMAC-SHA1 初始化链状态；种子顺序与原 EVP 实现逐位一致。 */
        [[nodiscard]] static auto InitializeChain(std::string_view Password,
                                                  std::span<const std::uint8_t> ServerRandom,
                                                  bool IncludeDirection, char Direction,
                                                  Sha1Chain &Chain) -> bool;

        Sha1Chain Chain_{};
        bool ChainValid_{false};
        char Direction_{TagClient};
        std::array<std::uint8_t, 32> Key_{};
        ProtectionMode Mode_{ProtectionMode::Application};
        bool Valid_{false};
    };

} // namespace Prism::Shadowtls::Detail
