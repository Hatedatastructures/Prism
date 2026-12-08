/**
 * @file Records.hpp
 * @brief Restls 认证和应用数据记录构建与解析。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Restls.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include <blake3.h>

namespace Prism::Restls::Detail
{
    /**
     * @brief Restls TLS 应用数据记录的构造参数。
     * @note 视图字段由调用方持有，构造期间须保持有效。
     */
    struct FrameOptions final
    {
        /** @brief 认证密钥。 */
        std::span<const std::uint8_t, 32> Secret;
        /** @brief 服务端随机数。 */
        std::span<const std::uint8_t, 32> ServerRandom;
        /** @brief 记录方向。 */
        FlowDirection Direction{FlowDirection::ToClient};
        /** @brief 记录计数器。 */
        std::uint64_t Counter{0};
        /** @brief 参与认证的客户端 Finished 字节，可为空。 */
        std::span<const std::uint8_t> ClientFinished;
        /** @brief 待封装的载荷。 */
        std::span<const std::uint8_t> Data;
        /** @brief 填充字节数。 */
        std::size_t PaddingLength{0};
        /** @brief 记录命令。 */
        std::uint8_t Command{CmdTypeNoop};
        /** @brief 命令参数。 */
        std::uint8_t CommandArgument{0};
    };

    /**
     * @brief Restls TLS 应用数据记录的解析参数。
     * @note 视图字段由调用方持有，解析期间须保持有效。
     */
    struct DecodeOptions final
    {
        /** @brief 认证密钥。 */
        std::span<const std::uint8_t, 32> Secret;
        /** @brief 服务端随机数。 */
        std::span<const std::uint8_t, 32> ServerRandom;
        /** @brief 记录方向。 */
        FlowDirection Direction{FlowDirection::ToClient};
        /** @brief 记录计数器。 */
        std::uint64_t Counter{0};
        /** @brief 参与认证的客户端 Finished 字节，可为空。 */
        std::span<const std::uint8_t> ClientFinished;
        /** @brief 可选的预计算方向前缀状态，仅本次解析期间借用。 */
        const blake3_hasher* BaseHasher{nullptr};
    };

    /**
     * @brief 已认证的 Restls 应用数据记录。
     */
    struct DecodedFrame final
    {
        /** @brief 解出的记录命令。 */
        std::uint8_t Command{CmdTypeNoop};
        /** @brief 解出的命令参数。 */
        std::uint8_t CommandArgument{0};
        /** @brief 记录中的填充字节数。 */
        std::size_t PaddingLength{0};
        /** @brief 拥有的明文载荷。 */
        std::vector<std::uint8_t> Data;
    };

    /**
     * @brief 已认证的 Restls 应用数据记录视图。
     * @note Data 借用自输入 wire 缓冲，解析后随 wire 保持有效。
     */
    struct DecodedFrameView final
    {
        /** @brief 解出的记录命令。 */
        std::uint8_t Command{CmdTypeNoop};
        /** @brief 解出的命令参数。 */
        std::uint8_t CommandArgument{0};
        /** @brief 记录中的填充字节数。 */
        std::size_t PaddingLength{0};
        /** @brief 借用自输入 wire 的明文载荷视图。 */
        std::span<const std::uint8_t> Data;
    };

    /**
     * @brief 从密码派生 RestlsSecret
     * @param Password 认证密码
     * @return 32 字节 RestlsSecret
     * @note 使用 BLAKE3 DeriveKey，上下文为 restls-traffic-key。
     */
    [[nodiscard]] inline auto DeriveSecret(std::string_view Password)
        -> std::array<std::uint8_t, 32>
    {
        blake3_hasher Hasher;
        blake3_hasher_init_derive_key(&Hasher, SecretCtx.data());
        blake3_hasher_update(&Hasher, reinterpret_cast<const std::uint8_t*>(Password.data()), Password.size());
        std::array<std::uint8_t, 32> Secret{};
        blake3_hasher_finalize(&Hasher, Secret.data(), Secret.size());
        return Secret;
    }

    /**
     * @brief 计算服务端认证掩码
     * @param Secret RestlsSecret（32 字节）
     * @param ServerRandom TLS ServerHello 随机数（32 字节）
     * @return 16 字节认证掩码
     * @note 使用密钥化 BLAKE3 处理服务端随机数。
     */
    [[nodiscard]] inline auto ComputeServerMask(std::span<const std::uint8_t, 32> Secret,
        std::span<const std::uint8_t, 32> ServerRandom)
        -> std::array<std::uint8_t, HsMaclen>
    {
        blake3_hasher Hasher;
        blake3_hasher_init_keyed(&Hasher, Secret.data());
        blake3_hasher_update(&Hasher, ServerRandom.data(), ServerRandom.size());
        std::array<std::uint8_t, HsMaclen> Mask{};
        blake3_hasher_finalize(&Hasher, Mask.data(), Mask.size());
        return Mask;
    }

    /** @brief 应用数据认证 MAC 的借用输入。 */
    struct AuthMacInput
    {
        /** @brief 认证使用的 32 字节 RestlsSecret，仅本次调用期间借用。 */
        std::span<const std::uint8_t, 32> Secret;
        /** @brief 32 字节 TLS 随机数，仅本次调用期间借用。 */
        std::span<const std::uint8_t, 32> ServerRandom;
        /** @brief 记录所属的数据流方向。 */
        FlowDirection direction{FlowDirection::ToClient};
        /** @brief 当前记录计数器。 */
        std::uint64_t counter{0};
        /** @brief 首次客户端 Finished 字节；其他记录为空。 */
        std::span<const std::uint8_t> ClientFinished;
        /** @brief 5 字节 TLS record 头，仅本次调用期间借用。 */
        std::span<const std::uint8_t> TlsHeader;
        /** @brief auth_mac 之后的 wire 数据，仅本次调用期间借用。 */
        std::span<const std::uint8_t> PayloadAfterMac;
    };

    /**
     * @brief 预计算绑定密钥、服务端随机数和方向的 BLAKE3 前缀状态。
     * @param Secret 32 字节认证密钥。
     * @param ServerRandom 32 字节 TLS 服务端随机数。
     * @param Direction 记录所属的数据流方向。
     * @return 已吸收前缀数据的 BLAKE3 哈希器状态，可按值复制后继续更新计数器和载荷。
     */
    [[nodiscard]] inline auto MakeDirectionBaseHasher(std::span<const std::uint8_t, 32> Secret,
        std::span<const std::uint8_t, 32> ServerRandom, const FlowDirection Direction)
        -> blake3_hasher
    {
        blake3_hasher Hasher;
        blake3_hasher_init_keyed(&Hasher, Secret.data());
        blake3_hasher_update(&Hasher, ServerRandom.data(), ServerRandom.size());
        std::string_view DirectionTag = DirToserver;
        if (Direction == FlowDirection::ToClient)
        {
            DirectionTag = DirToclient;
        }
        blake3_hasher_update(&Hasher, reinterpret_cast<const std::uint8_t*>(DirectionTag.data()),
            DirectionTag.size());
        return Hasher;
    }

    /**
     * @brief 从预计算前缀或输入参数初始化并更新计数器的 BLAKE3 哈希器。
     * @tparam InputType AuthMacInput 或 MaskInput。
     * @param Input 含 Secret、ServerRandom、direction 和 counter 的输入。
     * @param BaseHasher 可选的预计算方向前缀状态；为空时即时初始化。
     * @return 已吸收前缀与 8 字节大端计数器的哈希器。
     */
    template <class InputType>
    [[nodiscard]] inline auto StartRecordHasher(const InputType& Input, const blake3_hasher* BaseHasher)
        -> blake3_hasher
    {
        blake3_hasher Hasher;
        if (BaseHasher != nullptr)
        {
            Hasher = *BaseHasher;
        }
        else
        {
            Hasher = MakeDirectionBaseHasher(Input.Secret, Input.ServerRandom, Input.direction);
        }
        std::array<std::uint8_t, 8> CounterBytes{};
        for (std::size_t I = 0; I < 8; ++I)
        {
            CounterBytes[I] = static_cast<std::uint8_t>((Input.counter >> (56 - 8 * I)) & 0xFF);
        }
        blake3_hasher_update(&Hasher, CounterBytes.data(), CounterBytes.size());
        return Hasher;
    }

    /**
     * @brief 计算应用数据认证 MAC
     * @param Input 输入参数
     * @param BaseHasher 可选的预计算方向前缀状态；为空时按 Input 字段即时初始化。
     * @return 8 字节认证 MAC
     * @note 依次认证随机数、方向、计数器、可选 Finished、TLS 头和余下载荷。
     *       计数器按大端字节序构建。
     */
    [[nodiscard]] inline auto ComputeAuthMac(const AuthMacInput& Input, const blake3_hasher* BaseHasher = nullptr)
        -> std::array<std::uint8_t, AppdataMaclen>
    {
        blake3_hasher Hasher = StartRecordHasher(Input, BaseHasher);
        if (!Input.ClientFinished.empty())
        {
            blake3_hasher_update(&Hasher, Input.ClientFinished.data(), Input.ClientFinished.size());
        }
        blake3_hasher_update(&Hasher, Input.TlsHeader.data(), Input.TlsHeader.size());
        blake3_hasher_update(&Hasher, Input.PayloadAfterMac.data(), Input.PayloadAfterMac.size());
        std::array<std::uint8_t, AppdataMaclen> Mac{};
        blake3_hasher_finalize(&Hasher, Mac.data(), Mac.size());
        return Mac;
    }

    /** @brief 借用生成记录掩码所需的密钥、随机数和方向。 */
    struct MaskInput
    {
        /** @brief 掩码计算使用的 32 字节 RestlsSecret，仅调用期间借用。 */
        std::span<const std::uint8_t, 32> Secret;
        /** @brief 32 字节 TLS 随机数，仅调用期间借用。 */
        std::span<const std::uint8_t, 32> ServerRandom;
        /** @brief 记录所属的数据流方向。 */
        FlowDirection direction{FlowDirection::ToClient};
        /** @brief 当前记录计数器。 */
        std::uint64_t counter{0};
        /** @brief XOR 前最多 32 字节的明文样本，仅调用期间借用。 */
        std::span<const std::uint8_t> PlaintextSample;
    };

    /**
     * @brief 计算数据掩码（XOR 掩码，基于明文）
     * @param Input 输入参数
     * @param BaseHasher 可选的预计算方向前缀状态；为空时按 Input 字段即时初始化。
     * @return 4 字节 XOR 掩码
     * @note 明文样本最多使用前 32 字节。
     */
    [[nodiscard]] inline auto ComputeMask(const MaskInput& Input, const blake3_hasher* BaseHasher = nullptr)
        -> std::array<std::uint8_t, MaskLen>
    {
        blake3_hasher Hasher = StartRecordHasher(Input, BaseHasher);
        const auto SampleLen = std::min(Input.PlaintextSample.size(), std::size_t{32});
        if (SampleLen > 0)
        {
            blake3_hasher_update(&Hasher, Input.PlaintextSample.data(), SampleLen);
        }
        std::array<std::uint8_t, MaskLen> Mask{};
        blake3_hasher_finalize(&Hasher, Mask.data(), Mask.size());
        return Mask;
    }

    /**
     * @brief 将完整 Restls ApplicationData TLS 记录构造到调用方复用缓冲中。
     * @param Input 构造参数。
     * @param[out] Wire 接收完整 wire 的复用缓冲；失败时清空。
     * @param BaseHasher 可选的预计算方向前缀状态；为空时按 Input 字段即时初始化。
     * @return 成功返回 None；长度无效时返回 BadLength。
     */
    [[nodiscard]] inline auto BuildFrameInto(const FrameOptions& Input, std::vector<std::uint8_t>& Wire,
        const blake3_hasher* BaseHasher = nullptr)
        -> Error
    {
        if (Input.Data.size() > MaxDataLength ||
            Input.PaddingLength > MaxRecordPayload - AuthHdrlen - Input.Data.size())
        {
            Wire.clear();
            return Error::BadLength;
        }

        const auto PayloadLength = AuthHdrlen + Input.Data.size() + Input.PaddingLength;
        if (PayloadLength > 0xffffU)
        {
            Wire.clear();
            return Error::BadLength;
        }

        Wire.resize(TlsHdrlen + PayloadLength);
        Wire[0] = TlsApplicationData;
        Wire[1] = 0x03;
        Wire[2] = 0x03;
        Wire[3] = static_cast<std::uint8_t>(PayloadLength >> 8U);
        Wire[4] = static_cast<std::uint8_t>(PayloadLength);

        auto* Payload = Wire.data() + TlsHdrlen;
        Payload[AppdataMaclen] = static_cast<std::uint8_t>(Input.Data.size() >> 8U);
        Payload[AppdataMaclen + 1] = static_cast<std::uint8_t>(Input.Data.size());
        Payload[AppdataMaclen + 2] = Input.Command;
        Payload[AppdataMaclen + 3] = Input.CommandArgument;
        if (!Input.Data.empty())
        {
            std::memcpy(Payload + AuthHdrlen, Input.Data.data(), Input.Data.size());
        }
        if (Input.PaddingLength > 0)
        {
            std::fill_n(Payload + AuthHdrlen + Input.Data.size(), Input.PaddingLength, std::uint8_t{0});
        }

        const auto SampleLength = std::min<std::size_t>(32, PayloadLength - AuthHdrlen);
        const auto Mask = ComputeMask(
            MaskInput{.Secret = Input.Secret, .ServerRandom = Input.ServerRandom,
                .direction = Input.Direction, .counter = Input.Counter,
                .PlaintextSample = std::span<const std::uint8_t>(Payload + AuthHdrlen, SampleLength)},
            BaseHasher);
        for (std::size_t Index = 0; Index < 4; ++Index)
        {
            Payload[AppdataMaclen + Index] ^= Mask[Index];
        }

        const auto AuthMac = ComputeAuthMac(
            AuthMacInput{.Secret = Input.Secret, .ServerRandom = Input.ServerRandom,
                .direction = Input.Direction, .counter = Input.Counter,
                .ClientFinished = Input.ClientFinished, .TlsHeader = {Wire.data(), TlsHdrlen},
                .PayloadAfterMac = {Payload + AppdataMaclen, PayloadLength - AppdataMaclen}},
            BaseHasher);
        std::copy(AuthMac.begin(), AuthMac.end(), Payload);
        return Error::None;
    }

    /**
     * @brief 构造完整 Restls ApplicationData TLS 记录
     * @param Input 构造参数
     * @return 错误码与完整 wire；失败时 wire 为空
     * @note 输入载荷会复制到返回的记录中。
     */
    [[nodiscard]] inline auto BuildFrame(const FrameOptions& Input)
        -> std::pair<Error, std::vector<std::uint8_t>>
    {
        std::vector<std::uint8_t> Wire;
        const auto BuildError = BuildFrameInto(Input, Wire);
        return {BuildError, std::move(Wire)};
    }

    /**
     * @brief 解析并认证完整 Restls ApplicationData TLS 记录，返回借用视图。
     * @param Wire 完整记录。
     * @param Options 解析参数。
     * @param[out] Output 接收明文帧视图，调用开始时清空；Data 借用自 Wire。
     * @return 成功返回 None；数据不足、认证失败或格式错误时返回相应错误。
     */
    [[nodiscard]] inline auto DecodeFrameView(std::span<const std::uint8_t> Wire,
        const DecodeOptions& Options, DecodedFrameView& Output)
        -> Error
    {
        Output = {};
        if (Wire.size() < TlsHdrlen)
        {
            return Error::NeedMore;
        }
        if (Wire[0] != TlsApplicationData || Wire[1] != 0x03 || Wire[2] != 0x03)
        {
            return Error::BadMagic;
        }

        const auto PayloadLength = (static_cast<std::size_t>(Wire[3]) << 8U) | Wire[4];
        if (PayloadLength < AuthHdrlen || PayloadLength > MaxRecordPayload)
        {
            return Error::BadLength;
        }
        if (Wire.size() < TlsHdrlen + PayloadLength)
        {
            return Error::NeedMore;
        }
        if (Wire.size() != TlsHdrlen + PayloadLength)
        {
            return Error::BadLength;
        }

        const auto* Payload = Wire.data() + TlsHdrlen;
        const auto ExpectedMac = ComputeAuthMac(
            AuthMacInput{.Secret = Options.Secret, .ServerRandom = Options.ServerRandom,
                .direction = Options.Direction, .counter = Options.Counter,
                .ClientFinished = Options.ClientFinished, .TlsHeader = Wire.first(TlsHdrlen),
                .PayloadAfterMac = {Payload + AppdataMaclen, PayloadLength - AppdataMaclen}},
            Options.BaseHasher);
        std::uint8_t Difference = 0;
        for (std::size_t Index = 0; Index < AppdataMaclen; ++Index)
        {
            Difference |= static_cast<std::uint8_t>(Payload[Index] ^ ExpectedMac[Index]);
        }
        if (Difference != 0)
        {
            return Error::BadAuth;
        }

        const auto SampleLength = std::min<std::size_t>(32, PayloadLength - AuthHdrlen);
        const auto Mask = ComputeMask(
            MaskInput{.Secret = Options.Secret, .ServerRandom = Options.ServerRandom,
                .direction = Options.Direction, .counter = Options.Counter,
                .PlaintextSample = std::span<const std::uint8_t>(Payload + AuthHdrlen, SampleLength)},
            Options.BaseHasher);
        std::array<std::uint8_t, 4> LengthAndCommand{};
        std::copy_n(Payload + AppdataMaclen, LengthAndCommand.size(), LengthAndCommand.begin());
        for (std::size_t Index = 0; Index < LengthAndCommand.size(); ++Index)
        {
            LengthAndCommand[Index] ^= Mask[Index];
        }

        const auto DataLength = (static_cast<std::size_t>(LengthAndCommand[0]) << 8U) | LengthAndCommand[1];
        if (DataLength > PayloadLength - AuthHdrlen)
        {
            return Error::BadLength;
        }

        Output.Command = LengthAndCommand[2];
        Output.CommandArgument = LengthAndCommand[3];
        Output.PaddingLength = PayloadLength - AuthHdrlen - DataLength;
        Output.Data = std::span<const std::uint8_t>(Payload + AuthHdrlen, DataLength);
        return Error::None;
    }

    /**
     * @brief 解析并认证完整 Restls ApplicationData TLS 记录
     * @param Wire 完整记录
     * @param Options 解析参数
     * @param Output 接收明文帧，调用开始时清空。
     * @return 成功返回 None；数据不足、认证失败或格式错误时返回相应错误。
     */
    [[nodiscard]] inline auto DecodeFrame(std::span<const std::uint8_t> Wire, const DecodeOptions& Options,
        DecodedFrame& Output)
        -> Error
    {
        Output = {};
        DecodedFrameView View;
        const auto DecodeError = DecodeFrameView(Wire, Options, View);
        if (DecodeError != Error::None)
        {
            return DecodeError;
        }
        Output.Command = View.Command;
        Output.CommandArgument = View.CommandArgument;
        Output.PaddingLength = View.PaddingLength;
        Output.Data.assign(View.Data.begin(), View.Data.end());
        return Error::None;
    }

    /**
     * @brief 从 ServerHello TLS 记录中提取随机数。
     * @param Record 含 TLS 记录头的输入。
     * @return 长度和类型检查通过时返回 32 字节随机数，否则返回空值。
     * @note 不校验完整握手结构；HelloRetryRequest 须由调用方识别。
     */
    [[nodiscard]] inline auto ParseServerHelloRandom(std::span<const std::uint8_t> Record)
        -> std::optional<std::array<std::uint8_t, 32>>
    {
        constexpr std::uint8_t HandshakeRecord = 0x16;
        constexpr std::uint8_t ServerHelloMessage = 0x02;
        constexpr std::size_t RandomOffset = TlsHdrlen + 4 + 2;
        if (Record.size() < RandomOffset + 32U)
        {
            return std::nullopt;
        }
        if (Record[0] != HandshakeRecord)
        {
            return std::nullopt;
        }
        const auto PayloadLength = (static_cast<std::size_t>(Record[3]) << 8U) | Record[4];
        if (Record.size() < TlsHdrlen + PayloadLength || PayloadLength < 4U + 2U + 32U)
        {
            return std::nullopt;
        }
        if (Record[TlsHdrlen] != ServerHelloMessage)
        {
            return std::nullopt;
        }
        std::array<std::uint8_t, 32> Random{};
        std::copy_n(Record.begin() + static_cast<std::ptrdiff_t>(RandomOffset), Random.size(), Random.begin());
        return Random;
    }

    /**
     * @struct Tls13ClientAuthInput
     * @brief TLS 1.3 客户端认证的 ClientHello 派生输入
     */
    struct Tls13ClientAuthInput final
    {
        /** @brief 首个 key_share 的命名组编号。 */
        std::uint16_t KeyShareGroup{0};
        /** @brief 首个 key_share 的 key_exchange 字节。 */
        std::vector<std::uint8_t> KeyShareData;
        /** @brief 各 pre_shared_key identity 的拥有字节。 */
        std::vector<std::vector<std::uint8_t>> PskIdentities;
    };

    /**
     * @brief 计算 TLS 1.3 客户端认证 MAC
     * @param Secret RestlsSecret（32 字节）
     * @param Input ClientHello 派生输入
     * @return 16 字节认证 MAC
     * @note 按顺序计算 key_share 与各 PSK identity 的认证值。
     */
    [[nodiscard]] inline auto ComputeTls13ClientAuth(std::span<const std::uint8_t, 32> Secret,
        const Tls13ClientAuthInput& Input)
        -> std::array<std::uint8_t, HsMaclen>
    {
        blake3_hasher Hasher;
        blake3_hasher_init_keyed(&Hasher, Secret.data());
        const std::array<std::uint8_t, 2> Group{static_cast<std::uint8_t>(Input.KeyShareGroup >> 8U),
            static_cast<std::uint8_t>(Input.KeyShareGroup & 0xFFU)};
        blake3_hasher_update(&Hasher, Group.data(), Group.size());
        if (!Input.KeyShareData.empty())
        {
            blake3_hasher_update(&Hasher, Input.KeyShareData.data(), Input.KeyShareData.size());
        }
        for (const auto& Psk : Input.PskIdentities)
        {
            if (!Psk.empty())
            {
                blake3_hasher_update(&Hasher, Psk.data(), Psk.size());
            }
        }
        std::array<std::uint8_t, HsMaclen> Mac{};
        blake3_hasher_finalize(&Hasher, Mac.data(), Mac.size());
        return Mac;
    }

    /**
     * @brief 校验 TLS 1.3 客户端认证
     * @param Secret RestlsSecret（32 字节）
     * @param Input ClientHello 派生输入
     * @param SessionId ClientHello 的 32 字节 legacy_session_id
     * @return SessionId 为 32 字节且前 16 字节与认证值一致时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto VerifyTls13ClientAuth(std::span<const std::uint8_t, 32> Secret,
        const Tls13ClientAuthInput& Input, std::span<const std::uint8_t> SessionId)
        -> bool
    {
        constexpr std::size_t Tls13SessionIdLength = 32;
        if (SessionId.size() != Tls13SessionIdLength)
        {
            return false;
        }
        const auto Expected = ComputeTls13ClientAuth(Secret, Input);
        return std::equal(Expected.begin(), Expected.end(), SessionId.begin());
    }

    /**
     * @brief 对首个后端加密记录应用 Restls ServerMask
     * @param Record 后端返回的完整 TLS ApplicationData 记录
     * @param Secret RestlsSecret
     * @param ServerRandom TLS ServerHello random
     * @return 错误码与发给客户端的记录
     */
    [[nodiscard]] inline auto ProtectFirstEncrypted(std::span<const std::uint8_t> Record,
        std::span<const std::uint8_t, 32> Secret, std::span<const std::uint8_t, 32> ServerRandom)
        -> std::pair<Error, std::vector<std::uint8_t>>
    {
        if (Record.size() < TlsHdrlen)
        {
            return {Error::NeedMore, {}};
        }
        if (Record[0] != TlsApplicationData || Record[1] != 0x03 || Record[2] != 0x03)
        {
            return {Error::BadMagic, {}};
        }
        const auto PayloadLength = (static_cast<std::size_t>(Record[3]) << 8U) | Record[4];
        if (PayloadLength == 0 || PayloadLength > 0xffffU)
        {
            return {Error::BadLength, {}};
        }
        if (Record.size() < TlsHdrlen + PayloadLength)
        {
            return {Error::NeedMore, {}};
        }
        if (Record.size() != TlsHdrlen + PayloadLength)
        {
            return {Error::BadLength, {}};
        }

        std::vector<std::uint8_t> Protected(Record.begin(), Record.end());
        const auto Mask = ComputeServerMask(Secret, ServerRandom);
        const auto XorLength = std::min(HsMaclen, PayloadLength);
        for (std::size_t Index = 0; Index < XorLength; ++Index)
        {
            Protected[TlsHdrlen + Index] ^= Mask[Index];
        }
        return {Error::None, std::move(Protected)};
    }
} // namespace Prism::Restls::Detail
