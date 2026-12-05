/**
 * @file Classifier.hpp
 * @brief UDP 数据报分类与 QUIC connection id 提取。
 */
#pragma once

#include <Prism/Boundary/Quic/QuicCid.hpp>

#include <boost/asio/ip/udp.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <unordered_set>
#include <vector>

namespace Prism::Boundary
{

    /** @brief 入口分类器识别出的数据报类型。 */
    enum class DatagramKind : std::uint8_t
    {
        /** @brief 普通数据报或未通过 QUIC 长头检查的数据报。 */
        Ordinary,
        /** @brief 通过入口层 QUIC 特征分类的数据报。 */
        Quic,
        /** @brief 空数据报。 */
        Invalid,
    };

    /** @brief 入口分类器给出的路由提示，最终分发由调用方决定。 */
    enum class DatagramRoute : std::uint8_t
    {
        /** @brief 普通数据报。 */
        Ordinary,
        /** @brief 目标 CID 已在分类器登记。 */
        RegisteredCid,
        /** @brief QUIC 特征匹配，但没有已登记的目标 CID。 */
        UnknownCid,
        /** @brief 空数据报或 QUIC 头检查失败。 */
        Malformed,
    };

    /** @brief QUIC 入口头部检查的诊断结果。 */
    enum class QuicHeaderError : std::uint8_t
    {
        /** @brief 未发现头部错误。 */
        None,
        /** @brief 数据报为空。 */
        Empty,
        /** @brief 数据报不足以容纳长头的固定字段。 */
        TooShort,
        /** @brief QUIC 固定位无效。 */
        FixedBit,
        /** @brief QUIC 版本不受支持。 */
        UnsupportedVersion,
        /** @brief QUIC 包类型无效。 */
        PacketType,
        /** @brief QUIC 保留位无效。 */
        ReservedBits,
        /** @brief 连接 ID 长度无效。 */
        ConnectionIdLength,
        /** @brief 数据报在所需字段结束前截断。 */
        Truncated,
    };

    /** @brief 连接 ID 登记的结果。 */
    enum class QuicCidRegistration : std::uint8_t
    {
        /** @brief 本次插入了 ID。 */
        Inserted,
        /** @brief ID 已存在，未新增登记。 */
        AlreadyRegistered,
        /** @brief ID 为空或超过允许长度。 */
        Invalid,
    };

    /** @brief 按值保存数据报分类结果。 */
    struct DatagramClassification final
    {
        /** @brief 数据报分类。 */
        DatagramKind Kind{DatagramKind::Invalid};
        /** @brief CID 或未知短头前缀的哈希；不保证唯一。 */
        std::uint64_t ConnectionId{0};
        /** @brief 按当前 CID 登记状态产生的路由提示。 */
        DatagramRoute Route{DatagramRoute::Ordinary};
        /** @brief 入口头部检查结果。 */
        QuicHeaderError Error{QuicHeaderError::None};
        /** @brief 长头 QUIC 版本；短头及非 QUIC 数据报为零。 */
        std::uint32_t Version{0};
        /** @brief 复制的目标 CID；未取得精确 CID 时为空。 */
        QuicCid ConnectionIdBytes;
    };

    /**
     * @brief 根据入口头部特征和已登记 CID 分类数据报。
     * @note 与登记表修改并发的访问须由调用方同步。
     */
    class DatagramClassifier final
    {
    public:
        /**
         * @brief 同步检查数据报头部并生成分类结果。
         * @param Payload 调用期间借用的数据报字节。
         * @return 包含类型、路由提示及可能的头部错误的值。
         * @details 分类不保证最终接纳或路由。
         */
        [[nodiscard]] auto Classify(std::span<const std::byte> Payload) const
            -> DatagramClassification;

        /**
         * @brief 登记目标 CID 供后续分类。
         * @param ConnectionId 调用期间复制的非空 CID，最长 20 字节。
         * @return 区分本次插入、已有登记和无效输入。
         * @note 分配失败时异常向调用方传播。
         */
        [[nodiscard]] auto TryRegisterQuicCid(std::span<const std::byte> ConnectionId)
            -> QuicCidRegistration;

        /**
         * @brief 移除已登记的 CID；不存在或输入无效时无操作。
         * @param ConnectionId 调用期间借用的 CID。
         */
        auto RemoveQuicCid(std::span<const std::byte> ConnectionId)
            -> void;

        /**
         * @brief 查询已登记的 CID 数量。
         * @return 当前登记的 CID 个数。
         */
        [[nodiscard]] auto QuicCidCount() const noexcept
            -> std::size_t;

    private:
        /** @brief 支持的 CID 最大字节数。 */
        static constexpr std::size_t MaxConnectionIdLength = 20U;

        /** @brief 已登记 CID 的哈希函数。 */
        struct CidHash final
        {
            /**
             * @brief 计算 CID 的集合哈希。
             * @param Key 要计算的连接 ID。
             * @return CID 的哈希值。
             */
            [[nodiscard]] auto operator()(const QuicCid& Key) const noexcept
                -> std::size_t;
        };

        /** @brief 长头解析出的字段；目标 CID 借用原数据报。 */
        struct LongHeader final
        {
            /** @brief 解析出的 QUIC 版本。 */
            std::uint32_t Version{0};
            /** @brief 长头首字节中的包类型位。 */
            std::uint8_t PacketType{0};
            /** @brief 借用的目标 CID。 */
            std::span<const std::byte> DestinationCid;
        };

        /**
         * @brief 构造普通数据报的分类结果。
         * @param Error 长头或短头检查产生的错误，None 表示普通路由。
         * @return 带普通或畸形路由提示的分类值。
         */
        [[nodiscard]] static auto MakeOrdinary(const QuicHeaderError Error) noexcept
            -> DatagramClassification;

        /**
         * @brief 检查 QUIC 长头并查询目标 CID 登记状态。
         * @param Payload 调用期间借用的非空数据报。
         * @return 成功时返回 QUIC 分类，头部无效时返回带错误的普通分类。
         */
        [[nodiscard]] auto ClassifyLongHeader(std::span<const std::byte> Payload) const
            -> DatagramClassification;

        /**
         * @brief 检查短头并按已登记 CID 匹配最长前缀。
         * @param Payload 调用期间借用的非空数据报。
         * @return 返回普通、已登记 CID 或未知 CID 的分类结果。
         */
        [[nodiscard]] auto ClassifyShortHeader(std::span<const std::byte> Payload) const
            -> DatagramClassification;

        /**
         * @brief 解析并检查受支持的 QUIC 长头。
         * @param Payload 借用的数据报；成功输出的 CID 视图随其失效。
         * @param[out] Header 成功时接收版本、包类型和目标 CID。
         * @return 成功返回 None，否则返回具体头部错误。
         * @note 只接受版本 1；包类型和受保护的保留位不在此检查。
         */
        [[nodiscard]] static auto ParseLongHeader(std::span<const std::byte> Payload,
                                                  LongHeader& Header) noexcept
            -> QuicHeaderError;

        /**
         * @brief 计算最多前八字节的非零路由哈希。
         * @param Payload 调用期间借用的数据报或 CID。
         * @return 非零哈希值；该值不保证唯一。
         */
        [[nodiscard]] static auto HashPrefix(std::span<const std::byte> Payload) noexcept
            -> std::uint64_t;

        /**
         * @brief 查询完整 CID 是否已登记。
         * @param ConnectionId 调用期间借用的 CID。
         * @return 输入可表示且已登记时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRegistered(std::span<const std::byte> ConnectionId) const
            -> bool;

        /**
         * @brief 从短头中查找最长的已登记 CID。
         * @param Payload 借用的数据报。
         * @return 匹配到的 CID 视图；未匹配时为空，视图有效期不超过 Payload。
         */
        [[nodiscard]] auto FindExactShortCid(std::span<const std::byte> Payload) const noexcept
            -> std::span<const std::byte>;

        /**
         * @brief 构造 QUIC 分类结果并复制 CID。
         * @param Version 已解析的版本；短头使用零。
         * @param ConnectionId 调用期间借用的 CID，可为空。
         * @param Registered 是否命中已登记 CID。
         * @return 对应已登记或未知 CID 路由的分类值。
         */
        [[nodiscard]] static auto MakeQuic(const std::uint32_t Version,
                                           std::span<const std::byte> ConnectionId, const bool Registered)
            -> DatagramClassification;

        /** @brief 当前登记的 CID 集合。 */
        std::unordered_set<QuicCid, CidHash> RegisteredCids_;
        /** @brief 已登记 CID 长度对应的位集合。 */
        std::uint32_t RegisteredLengths_{0};
    };

    struct BoundaryPacketView;

    /** @brief 异步回退路径拥有的数据报。 */
    struct BoundaryPacket final
    {
        /** @brief 拥有的数据报字节。 */
        std::vector<std::byte> Payload;
        /** @brief 数据报来源端点。 */
        boost::asio::ip::udp::endpoint Peer;
        /** @brief 接收时产生的分类结果。 */
        DatagramClassification Classification{};
        /** @brief 接收顺序编号。 */
        std::uint64_t Sequence{0};

        /**
         * @brief 借用本包供同步处理。
         * @return 引用本包字段的视图；字段失效或本包销毁时不得再使用。
         */
        [[nodiscard]] operator BoundaryPacketView() const noexcept;
    };

    /**
     * @brief 同步分发期间借用接收缓冲、端点及分类结果。
     * @details 不得跨异步挂起；延迟处理须先调用 Own。
     */
    struct BoundaryPacketView final
    {
        /** @brief 调用方借出的数据报字节。 */
        std::span<const std::byte> Payload;
        /** @brief 借用的数据报来源端点。 */
        const boost::asio::ip::udp::endpoint& Peer;
        /** @brief 借用的接收分类结果。 */
        const DatagramClassification& Classification;
        /** @brief 按值保存的接收顺序编号。 */
        std::uint64_t Sequence{0};

        /**
         * @brief 复制数据报及其元数据，供延迟处理。
         * @return 独立拥有字节、端点和分类结果的数据包。
         * @note 复制期间的分配异常向调用方传播。
         */
        [[nodiscard]] auto Own() const
            -> BoundaryPacket
        {
            return {std::vector<std::byte>(Payload.begin(), Payload.end()), Peer, Classification, Sequence};
        }
    };

    /** @brief 每次监听读就绪最多一起移交的数据报数量。 */
    inline constexpr std::size_t DatagramReceiveBatchLimit{16U};

    /**
     * @brief 将拥有型数据报转换为只借用载荷的视图。
     * @return 有效期受当前数据报和载荷所有权约束的视图。
     */
    inline BoundaryPacket::operator BoundaryPacketView() const noexcept
    {
        return {Payload, Peer, Classification, Sequence};
    }

} // namespace Prism::Boundary
