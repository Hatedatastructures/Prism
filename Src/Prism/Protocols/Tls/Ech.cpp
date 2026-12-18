/**
 * @file Ech.cpp
 * @brief ECH 密钥文件 prepare 和 Native TLS context 安装实现。
 */
#include <Prism/Protocols/Tls/EchPrepare.hpp>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hpke.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace
{

    /** @brief 单个序列化 ECHConfig 文件的最大字节数。 */
    constexpr std::size_t MaxSerializedEchConfigBytes = 65535U;

    /**
     * @brief 释放 HPKE 密钥。
     * @param Key 待释放的密钥；允许为空。
     */
    auto HpkeKeyFree(EVP_HPKE_KEY* Key)
        -> void
    {
        if (Key)
        {
            EVP_HPKE_KEY_free(Key);
        }
    }

    /** @brief 独占持有 HPKE 密钥。 */
    using HpkeKeyPtr = std::unique_ptr<EVP_HPKE_KEY, decltype(&HpkeKeyFree)>;

    /**
     * @brief 从 X25519 私钥构造 HPKE 密钥。
     * @param PrivateKey 调用期间借用的原始私钥。
     * @return 拥有密钥的句柄；分配或初始化失败时为空。
     */
    auto MakeHpkeKey(const std::span<const std::uint8_t, Prism::Ech::Detail::PrivateKeyLen> PrivateKey)
        -> HpkeKeyPtr
    {
        auto* Key = EVP_HPKE_KEY_new();
        if (!Key)
        {
            return HpkeKeyPtr(nullptr, &HpkeKeyFree);
        }
        if (!EVP_HPKE_KEY_init(Key, EVP_hpke_x25519_hkdf_sha256(), PrivateKey.data(), PrivateKey.size()))
        {
            EVP_HPKE_KEY_free(Key);
            return HpkeKeyPtr(nullptr, &HpkeKeyFree);
        }
        return HpkeKeyPtr(Key, &HpkeKeyFree);
    }

    /**
     * @brief 检查文件大小是否在非零上限内。
     * @param Path 文件路径。
     * @param Maximum 允许的最大字节数。
     * @return 有效大小；查询失败、文件为空或超限时返回错误。
     */
    [[nodiscard]] auto ReadFileSize(const std::filesystem::path& Path, const std::uintmax_t Maximum)
        -> std::expected<std::uintmax_t, Prism::Fault::Failure>
    {
        std::error_code Error;
        const auto Size = std::filesystem::file_size(Path, Error);
        if (Error)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::FileOpenfail, Error});
        }
        if (Size == 0 || Size > Maximum)
        {
            auto Code = Prism::Fault::Code::InvalidArgument;
            if (Size > Maximum)
            {
                Code = Prism::Fault::Code::OversizedMsg;
            }
            return std::unexpected(Prism::Fault::Failure{Code});
        }
        return Size;
    }

    /** @brief 持有读取期间的私钥副本，析构时清零。 */
    struct SensitivePrivateKey final
    {
        /** @brief 原始私钥字节。 */
        std::array<std::uint8_t, Prism::Ech::Detail::PrivateKeyLen> Bytes{};

        /** @brief 清零私钥缓冲。 */
        ~SensitivePrivateKey()
        {
            OPENSSL_cleanse(Bytes.data(), Bytes.size());
        }
    };

    /**
     * @brief 读取固定长度的原始私钥。
     * @param Path 私钥文件路径。
     * @param[out] Output 接收私钥；读取失败时可能已部分更新。
     * @return 读取成功时为空；文件或长度无效时返回错误。
     */
    [[nodiscard]] auto ReadPrivateKey(const std::filesystem::path& Path, SensitivePrivateKey& Output)
        -> std::expected<void, Prism::Fault::Failure>
    {
        const auto Size = ReadFileSize(Path, Output.Bytes.size());
        if (!Size)
        {
            return std::unexpected(Size.error());
        }
        if (*Size != Output.Bytes.size())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        std::ifstream File(Path, std::ios::binary);
        if (!File)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::FileOpenfail});
        }
        File.read(reinterpret_cast<char*>(Output.Bytes.data()),
            static_cast<std::streamsize>(Output.Bytes.size()));
        if (File.gcount() != static_cast<std::streamsize>(Output.Bytes.size()) ||
            File.peek() != std::char_traits<char>::eof())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        return {};
    }

    /**
     * @brief 读取单个序列化 ECHConfig 文件。
     * @param Path 配置文件路径。
     * @return 配置字节；文件为空、超限或读取失败时返回错误。
     */
    [[nodiscard]] auto ReadSerializedEchConfig(const std::filesystem::path& Path)
        -> std::expected<std::vector<std::uint8_t>, Prism::Fault::Failure>
    {
        const auto Size = ReadFileSize(Path, MaxSerializedEchConfigBytes);
        if (!Size)
        {
            return std::unexpected(Size.error());
        }
        std::vector<std::uint8_t> Config(static_cast<std::size_t>(*Size));
        std::ifstream File(Path, std::ios::binary);
        if (!File)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::FileOpenfail});
        }
        File.read(reinterpret_cast<char*>(Config.data()), static_cast<std::streamsize>(Config.size()));
        if (File.gcount() != static_cast<std::streamsize>(Config.size()) ||
            File.peek() != std::char_traits<char>::eof())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ConfigErr});
        }
        return Config;
    }

} // namespace

namespace Prism::Ech::Detail
{

    auto MakeEchKeys(const std::span<const std::uint8_t, PrivateKeyLen> PrivateKey,
        const std::span<const std::uint8_t> EchConfig)
        -> EchKeys
    {
        auto Key = MakeHpkeKey(PrivateKey);
        if (!Key)
        {
            return EchKeys(nullptr, &SSL_ECH_KEYS_free);
        }
        EchKeys Keys(SSL_ECH_KEYS_new(), &SSL_ECH_KEYS_free);
        if (!Keys)
        {
            return Keys;
        }
        if (!SSL_ECH_KEYS_add(Keys.get(), 1, EchConfig.data(), EchConfig.size(), Key.get()))
        {
            return EchKeys(nullptr, &SSL_ECH_KEYS_free);
        }
        return Keys;
    }

    auto PrepareServerKeyFiles(const std::filesystem::path& PrivateKeyPath,
        const std::filesystem::path& EchConfigPath)
        -> std::expected<EchKeys, Prism::Fault::Failure>
    {
        SensitivePrivateKey PrivateKey;
        if (const auto Read = ReadPrivateKey(PrivateKeyPath, PrivateKey); !Read)
        {
            return std::unexpected(Read.error());
        }
        auto Config = ReadSerializedEchConfig(EchConfigPath);
        if (!Config)
        {
            return std::unexpected(Config.error());
        }
        auto Keys = MakeEchKeys(PrivateKey.Bytes, *Config);
        if (!Keys)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ConfigErr});
        }
        return std::move(Keys);
    }

} // namespace Prism::Ech::Detail

namespace Prism::Ech
{
    PrepKeys::PrepKeys(Detail::EchKeys Keys) : Keys_(std::move(Keys))
    {
    }

    auto PrepareServerKeys(const ServerKeyFiles Files)
        -> std::expected<PrepKeys, Prism::Fault::Failure>
    {
        if (Files.PrivateKey.empty() || Files.EchConfig.empty())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto Keys = Detail::PrepareServerKeyFiles(Files.PrivateKey, Files.EchConfig);
        if (!Keys)
        {
            return std::unexpected(Keys.error());
        }
        return PrepKeys(std::move(*Keys));
    }

    auto InstallServerKeys(SSL_CTX* Context, PrepKeys Prepared)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Context || !Prepared.Keys_)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (SSL_CTX_set1_ech_keys(Context, Prepared.Keys_.get()) != 1)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::CryptoError});
        }
        return {};
    }

} // namespace Prism::Ech
