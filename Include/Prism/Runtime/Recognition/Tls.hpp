/**
 * @file Tls.hpp
 * @brief TLS ClientHello 记录解析。
 * @note 解析器提取 ClientHello 特征，不执行 TLS 握手。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Runtime/Recognition/ProbeBuffer.hpp>

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Recognition
{
    /** @brief TLS 记录头长度，单位为字节。 */
    inline constexpr std::size_t TlsRecordHeaderSize = 5;
    /** @brief 单条 TLS 记录载荷的字节上限。 */
    inline constexpr std::size_t MaxTlsRecordPayload = 16 * 1024;
    /** @brief ClientHello 的字节上限。 */
    inline constexpr std::size_t MaxTlsClientHelloBytes = 64 * 1024;
    /** @brief TLS 会话标识的字节上限。 */
    inline constexpr std::size_t MaxTlsSessionIdBytes = 32;
} // namespace Prism::Recognition

namespace Prism::Recognition
{

    namespace Net = boost::asio;

    /** @brief 零分配 ClientHello 视图中的最大内联 ALPN 条目数。 */
    inline constexpr std::size_t MaxInlineAlpnProtocols = 8;

    /**
     * @struct ClientHelloView
     * @brief 单遍零分配解析产出的 ClientHello 借用视图。
     * @details 所有切片借用原始输入缓冲，调用方须保活。
     */
    struct ClientHelloView final
    {
        /** @brief server_name 扩展中的主机名视图。 */
        std::string_view ServerName{};
        /** @brief ALPN 扩展中的前若干协议视图。 */
        std::array<std::string_view, MaxInlineAlpnProtocols> AlpnProtocols{};
        /** @brief 实际写入 AlpnProtocols 的协议数量。 */
        std::uint8_t AlpnCount{0};
        /** @brief ClientHello 会话标识字节视图。 */
        std::span<const std::uint8_t> SessionId{};
        /** @brief ClientHello 32 字节随机数视图。 */
        std::span<const std::uint8_t> Random{};
        /** @brief 独立或混合 X25519 公钥的 32 字节视图。 */
        std::span<const std::uint8_t> X25519Key{};
        /** @brief 单记录快速路径下的完整记录前缀视图。 */
        std::span<const std::uint8_t> RawRecord{};
        /** @brief 单记录快速路径下的完整握手消息视图。 */
        std::span<const std::uint8_t> RawMessage{};
        /** @brief ClientHello 中的 legacy_version。 */
        std::uint16_t LegacyVersion{0};
        /** @brief 解析消耗的输入前缀字节数。 */
        std::size_t ConsumedBytes{0};
        /** @brief 返回 NeedMore 时建议继续读取的总字节数。 */
        std::size_t RequiredBytes{TlsRecordHeaderSize};
        /** @brief 是否提取到 32 字节 X25519 公钥。 */
        bool HasX25519{false};
        /** @brief 是否出现 X25519MLKEM768 命名组。 */
        bool HasX25519MLKEM768{false};
        /** @brief 是否存在非空 ALPN 扩展。 */
        bool HasAlpn{false};
        /** @brief 是否存在 pre_shared_key 扩展。 */
        bool HasPsk{false};
        /** @brief 是否存在 ECH 扩展。 */
        bool HasEch{false};
    };

    /**
     * @brief 零分配解析单个 ClientHello 握手消息。
     * @param Message 含 4 字节握手头的完整握手消息，视图生命周期不得超过此缓冲。
     * @param[out] View 接收解析结果，调用前会被重置。
     * @return 解析成功返回 Error::None，否则返回 Error::BadMessage。
     */
    [[nodiscard]] auto ParseClientHelloMessageView(std::span<const std::uint8_t> Message,
        ClientHelloView& View) noexcept
        -> Error;

    /**
     * @brief 单遍零分配扫描并解析单记录 ClientHello；跨记录输入自动回退多记录重组。
     * @param RecordSequence 调用期间借用的 TLS record 字节序列。
     * @param[out] View 接收零分配视图；返回 NeedMore 时填充 RequiredBytes。
     * @return 成功返回 Error::None，不足返回 Error::NeedMore，格式或长度非法返回对应错误。
     */
    [[nodiscard]] auto ParseClientHelloView(std::span<const std::uint8_t> RecordSequence,
        ClientHelloView& View) noexcept
        -> Error;

    /** @brief 从 ClientHello 提取的特征；解析失败时可能仅填充部分字段。 */
    struct ClientHelloFeatures
    {
        /** @brief 从 server_name 扩展提取的主机名。 */
        std::string ServerName;
        /** @brief ClientHello 中的会话标识。 */
        std::vector<std::uint8_t> SessionId;
        /** @brief supported_versions 扩展中的版本列表。 */
        std::vector<std::uint16_t> Versions;
        /** @brief key_share 扩展中出现的命名组。 */
        std::vector<std::uint16_t> KeyShareGroups;
        /** @brief ClientHello 中的 legacy_version。 */
        std::uint16_t LegacyVersion{0};
        /** @brief ClientHello 中的随机字段。 */
        std::array<std::uint8_t, 32> Random{};
        /** @brief 从独立组或混合组提取的 X25519 公钥组件。 */
        std::array<std::uint8_t, 32> X25519Key{};
        /** @brief 重组后的握手消息，包含握手头。 */
        std::vector<std::uint8_t> RawMessage;
        /** @brief 输入中截至 ClientHello 结束的记录前缀，末条记录可能未完整包含。 */
        std::vector<std::uint8_t> RawRecord;
        /** @brief ALPN 扩展中的协议名称列表。 */
        std::vector<std::string> AlpnProtocols;
        /** @brief ClientHello 结束位置对应的输入前缀长度，单位为字节。 */
        std::size_t ConsumedBytes{0};
        /** @brief 是否提取到长度符合要求的 32 字节 X25519 组件。 */
        bool HasX25519{false};
        /** @brief 是否出现 X25519MLKEM768 命名组，不保证提取到 X25519 组件。 */
        bool HasX25519MLKEM768{false};
        /** @brief 是否成功解析 ALPN 扩展。 */
        bool HasAlpn{false};
        /** @brief 是否出现 pre_shared_key 扩展，不表示已验证其内容。 */
        bool HasPsk{false};
        /** @brief 是否出现 ECH 扩展，不表示已解密或接受 ECH。 */
        bool HasEch{false};
    };

    namespace detail
    {

        /**
         * @brief 从指定位置读取大端 16 位整数。
         * @param Data 调用期间借用的字节序列。
         * @param Offset 起始字节位置。
         * @param[out] Value 接收读取结果；输入不足时不修改。
         * @return 位置有效且有足够字节时为 true，否则为 false。
         */
        [[nodiscard]] auto ReadU16(std::span<const std::uint8_t> Data, std::size_t Offset,
            std::uint16_t& Value) noexcept
            -> bool;

        /**
         * @brief 从指定位置读取大端 24 位整数。
         * @param Data 调用期间借用的字节序列。
         * @param Offset 起始字节位置。
         * @param[out] Value 接收读取结果；输入不足时不修改。
         * @return 位置有效且有足够字节时为 true，否则为 false。
         */
        [[nodiscard]] auto ReadU24(std::span<const std::uint8_t> Data, std::size_t Offset,
            std::size_t& Value) noexcept
            -> bool;

        /**
         * @brief 解析 server_name 扩展的名称列表。
         * @param Data 调用期间借用的扩展载荷。
         * @param[in,out] ServerName 原名称为空时接收主机名；失败时可能已修改。
         * @return 长度和条目格式符合解析条件时为 true，否则为 false。
         */
        [[nodiscard]] auto ParseServerName(std::span<const std::uint8_t> Data, std::string& ServerName)
            -> bool;

        /**
         * @brief 解析 ALPN 扩展的协议列表。
         * @param Data 调用期间借用的扩展载荷。
         * @param[in,out] Protocols 追加协议名称的列表；失败时可能已部分追加。
         * @return 格式符合解析条件且结果列表非空时为 true，否则为 false。
         */
        [[nodiscard]] auto ParseAlpn(std::span<const std::uint8_t> Data, std::vector<std::string>& Protocols)
            -> bool;

        /**
         * @brief 解析 supported_versions 扩展。
         * @param Data 调用期间借用的扩展载荷。
         * @param[in,out] Versions 接收追加版本号的列表。
         * @return 长度和版本列表符合解析条件时为 true，否则为 false。
         */
        [[nodiscard]] auto ParseVersions(std::span<const std::uint8_t> Data,
            std::vector<std::uint16_t>& Versions)
            -> bool;

        /**
         * @brief 解析 key_share 扩展并提取符合长度要求的组件。
         * @param Data 调用期间借用的扩展载荷。
         * @param[in,out] Features 接收命名组和密钥组件；失败时可能已部分修改。
         * @return 长度和条目格式符合解析条件时为 true，否则为 false。
         */
        [[nodiscard]] auto ParseKeyShare(std::span<const std::uint8_t> Data, ClientHelloFeatures& Features)
            -> bool;

        /** @brief 扫描 ClientHello 的状态、读取边界和已重组握手数据。 */
        struct ClientHelloScan
        {
            /** @brief 扫描状态；输入不足时为 NeedMore。 */
            Error Status{Error::NeedMore};
            /** @brief 输入不足时继续扫描所需的总字节数。 */
            std::size_t Required{TlsRecordHeaderSize};
            /** @brief 扫描成功时 ClientHello 在原输入中的结束位置。 */
            std::size_t RecordEnd{0};
            /** @brief 已知的握手消息长度，包含握手头。 */
            std::size_t MessageSize{0};
            /** @brief 已从记录中重组的握手字节。 */
            std::vector<std::uint8_t> Handshake;
        };

        /**
         * @brief 扫描跨记录的首个 ClientHello 及下一读取边界。
         * @param Data 调用期间借用的记录序列。
         * @return 扫描状态、字节边界和已重组的握手数据。
         */
        [[nodiscard]] auto ScanClientHello(std::span<const std::uint8_t> Data)
            -> ClientHelloScan;

        /**
         * @brief 将预读状态映射为 ClientHello 读取错误。
         * @param Fill 调用期间借用的预读结果。
         * @return 对应的 EOF、长度或 I/O 错误；其他状态映射为 NeedMore。
         */
        [[nodiscard]] auto MapProbeFill(const ProbeFillResult& Fill) noexcept
            -> Error;

    } // namespace detail

    namespace detail
    {

        /**
         * @brief 解析 ClientHello 的扩展列表。
         * @param Message 调用期间借用的握手消息。
         * @param[in,out] Offset 扩展长度字段的位置；处理过程中会向后推进。
         * @param[in,out] Features 接收解析的特征；失败时可能已部分修改。
         * @return 按解析器检查完成时为 true，否则为 false。
         */
        [[nodiscard]] auto ParseExtensions(std::span<const std::uint8_t> Message, std::size_t& Offset,
            ClientHelloFeatures& Features)
            -> bool;

        /**
         * @brief 解析重组后的 ClientHello 握手消息。
         * @param Message 调用期间借用且包含握手头的消息。
         * @param[in,out] Features 接收解析的特征；失败时可能已部分修改。
         * @return 解析成功时为 None，失败时为 BadMessage。
         */
        [[nodiscard]] auto ParseClientHelloMessage(std::span<const std::uint8_t> Message,
            ClientHelloFeatures& Features)
            -> Error;

    } // namespace detail

    /**
     * @brief 从一个或多个 TLS record 中增量解析首个 ClientHello。
     * @param RecordSequence 调用期间借用的 TLS record 序列。
     * @return 返回错误码和特征；输入尚不完整时为 NeedMore，解析失败时特征可能仅部分填充。
     */
    [[nodiscard]] auto ParseClientHelloProgress(std::span<const std::uint8_t> RecordSequence)
        -> std::pair<Error, ClientHelloFeatures>;

    /**
     * @brief 解析首个 ClientHello，并将不完整输入映射为格式错误。
     * @param RecordSequence 调用期间借用的 TLS record 序列。
     * @return 返回错误码和特征；NeedMore 映射为 BadMessage，失败时特征可能仅部分填充。
     */
    [[nodiscard]] auto ParseClientHello(std::span<const std::uint8_t> RecordSequence)
        -> std::pair<Error, ClientHelloFeatures>;

    /**
     * @brief 通过 ProbeBuf 增量读取并解析 ClientHello。
     * @param Transport 借用至等待结束的入站传输。
     * @param Buffer 借用至等待结束的连接级预读缓冲。
     * @return 等待解析或读取结束后返回错误码与特征；长度超限、提前结束和 I/O 失败映射为相应错误。
     * @note 按解析所需边界增量读取；首个 ClientHello 完成后停止，已有预读保留在 Buffer。
     *       同次读取若已补全 ClientHello，即使伴随终态也优先返回解析结果；本方法不负责最终关闭和排空。
     */
    [[nodiscard]] auto ReadClientHello(Prism::IoTransport& Transport, ProbeBuf& Buffer)
        -> Net::awaitable<std::pair<Error, ClientHelloFeatures>>;

} // namespace Prism::Recognition
