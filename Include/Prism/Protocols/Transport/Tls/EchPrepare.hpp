/**
 * @file EchPrepare.hpp
 * @brief ECH 服务端密钥准备与 SSL_CTX 绑定接口。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Transport/Tls/EchKey.hpp>

#include <openssl/ssl.h>

#include <expected>
#include <filesystem>
#include <memory>
#include <utility>

namespace Prism::Ech::Detail
{
    /**
     * @brief 从原始私钥和单个序列化 ECHConfig 构造拥有型服务端 key container。
     * @param PrivateKeyPath 精确 32 字节 X25519 原始私钥文件。
     * @param EchConfigPath 单个 ECHConfig 文件；不接受 ECHConfigList。
     * @return 可安装的 owning key container；失败保留文件/配置错误。
     */
    [[nodiscard]] auto PrepareServerKeyFiles(const std::filesystem::path& PrivateKeyPath,
        const std::filesystem::path& EchConfigPath)
        -> std::expected<EchKeys, Prism::Fault::Failure>;
} // namespace Prism::Ech::Detail

namespace Prism::Ech
{
    /** @brief ECH 单个服务端 key 的原始文件位置。 */
    struct ServerKeyFiles final
    {
        /** @brief 原始 X25519 私钥文件路径。 */
        std::filesystem::path PrivateKey;
        /** @brief 单个序列化 ECHConfig 文件路径。 */
        std::filesystem::path EchConfig;
    };

    /**
     * @brief 持有已准备、尚未绑定的 ECH 密钥，只能移动。
     * @details 析构时释放持有的密钥引用。
     */
    class PrepKeys final
    {
    public:
        /**
         * @brief 移交已准备的密钥。
         * @param 1 移交密钥的对象。
         */
        PrepKeys(PrepKeys&&) noexcept = default;

        /**
         * @brief 替换已持有的密钥。
         * @param 1 移交密钥的对象。
         * @return 接收密钥的当前对象。
         */
        auto operator=(PrepKeys&&) noexcept -> PrepKeys& = default;

        /**
         * @brief 禁止复制已准备的密钥。
         * @param 1 不可复制的密钥对象。
         */
        PrepKeys(const PrepKeys&) = delete;

        /**
         * @brief 禁止复制赋值已准备的密钥。
         * @param 1 不可复制的密钥对象。
         * @return 此操作已禁用，不会返回。
         */
        auto operator=(const PrepKeys&) -> PrepKeys& = delete;

        /** @brief 释放当前持有的密钥引用。 */
        ~PrepKeys() = default;

    private:
        /**
         * @brief 读取并校验服务端 ECH 密钥。
         * @param Files 私钥和单个 ECHConfig 文件路径。
         * @return 成功返回一次性密钥，读取或校验失败时返回错误。
         */
        friend auto PrepareServerKeys(ServerKeyFiles Files)
            -> std::expected<PrepKeys, Prism::Fault::Failure>;

        /**
         * @brief 将一次性 ECH 密钥安装到 TLS 上下文。
         * @param Context 调用期间借用的非空 TLS 上下文。
         * @param Prepared 按值移交的一次性 ECH 密钥。
         * @return 安装成功时返回空结果，否则返回错误。
         */
        friend auto InstallServerKeys(SSL_CTX* Context, PrepKeys Prepared)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 接收已准备的 BoringSSL 密钥。
         * @param Keys 移交的密钥所有权。
         */
        explicit PrepKeys(Detail::EchKeys Keys);

        /** @brief 持有的 BoringSSL 密钥引用。 */
        Detail::EchKeys Keys_{nullptr, &SSL_ECH_KEYS_free};
    };

    /**
     * @brief 冷读 raw X25519 key 与单个序列化 ECHConfig 并验证二者匹配。
     * @param Files 私钥和单个 ECHConfig 文件路径；Config 不是外层 ECHConfigList。
     * @return 一次性 prepared keys；文件、长度、格式或公私钥不匹配时返回 typed Fault。
     * @note 读取上限分别为 32 字节私钥和 65535 字节 ECHConfig；不会记录文件内容。
     * @note 准备阶段保存的原始私钥副本在离开作用域时清零。
     */
    [[nodiscard]] auto PrepareServerKeys(ServerKeyFiles Files)
        -> std::expected<PrepKeys, Prism::Fault::Failure>;

    /**
     * @brief 将 prepared keys 一次性绑定到 Native TLS context。
     * @param Context 活至所有服务端 TLS 连接和握手退出的 SSL_CTX。
     * @param Prepared 移交的 prepared owner；成功后 SSL_CTX 通过 BoringSSL set1 增加引用。
     * @return 绑定成功时为空；上下文或密钥无效、安装失败时返回错误。
     * @note prepare 将唯一 ECHConfig 注册为 retry config，满足 BoringSSL 安装前提。
     */
    [[nodiscard]] auto InstallServerKeys(SSL_CTX* Context, PrepKeys Prepared)
        -> std::expected<void, Prism::Fault::Failure>;
} // namespace Prism::Ech
