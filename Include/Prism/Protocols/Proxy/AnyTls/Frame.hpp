/** @file Frame.hpp @brief AnyTLS 独立 SETTINGS/SYN/PSH/FIN wire 与精确读取。 */
#pragma once
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <vector>

namespace Prism::Anytls
{
    namespace Net = boost::asio;

    /** @brief AnyTLS 帧的命令类型。 */
    enum class Command : std::uint8_t
    {
        /** @brief 填充数据。 */
        Waste = 0,
        /** @brief 建立流。 */
        Syn = 1,
        /** @brief 传输流数据。 */
        Push = 2,
        /** @brief 结束流。 */
        Fin = 3,
        /** @brief 客户端设置。 */
        Settings = 4,
        /** @brief 警告或错误通知。 */
        Alert = 5,
        /** @brief 更新填充设置。 */
        UpdatePadding = 6,
        /** @brief 建流结果确认。 */
        SynAck = 7,
        /** @brief 心跳请求。 */
        HeartRequest = 8,
        /** @brief 心跳响应。 */
        HeartResponse = 9,
        /** @brief 服务端设置。 */
        ServerSettings = 10
    };

    /** @brief 一条完整拥有的协议帧；producer/writer 不借用调用者 payload。 */
    struct Frame final
    {
        /** @brief 帧命令。 */
        Command Kind{Command::Waste};
        /** @brief 帧所属的流标识。 */
        std::uint32_t StreamId{0};
        /** @brief 由帧持有的载荷。 */
        std::vector<std::byte> Payload;
    };

    /**
     * @brief 借用型完整帧输入。
     * @details 载荷借用期限由具体操作规定。
     */
    struct FrameView final
    {
        /** @brief 帧命令。 */
        Command Kind{Command::Waste};
        /** @brief 帧所属的流标识。 */
        std::uint32_t StreamId{0};
        /** @brief 调用方持有的载荷视图。 */
        std::span<const std::byte> Payload;
    };

    /**
     * @brief 持有 AnyTLS 连续帧读取状态。
     * @details 同一字节流须复用本对象并串行读取。
     * @note 本对象不接管传输的半关闭或最终关闭。
     */
    class FrameReader final
    {
    public:
        /**
         * @brief 创建读取器并持有传输共享 owner。
         * @param Stream 被读取的共享传输；调用方仍拥有关闭和半关闭职责。
         */
        explicit FrameReader(Prism::SharedIoTransport Stream);

        /**
         * @brief 创建使用独占读取接口的读取器。
         * @param Stream 被读取的共享传输；调用方仍负责关闭。
         * @param Fast 移交的读取接口；非空时优先用于读取。
         */
        FrameReader(Prism::SharedIoTransport Stream, std::unique_ptr<Prism::Transport::ByteStream> Fast);

        /**
         * @brief 创建使用指定数据面的读取器。
         * @param Stream 被读取的共享传输；调用方仍负责关闭。
         * @param Fast 移交的可选读取接口；Plane 为空时优先使用。
         * @param Plane 优先使用的借用数据面，须活到读取器和读取操作结束。
         * @note 即使提供 Plane，也须至少提供 Stream 或 Fast 才能读取。
         */
        FrameReader(Prism::SharedIoTransport Stream, std::unique_ptr<Prism::Transport::ByteStream> Fast,
            Prism::Transport::ByteStream* Plane);

        /**
         * @brief 禁止复制读取器。
         * @param 1 不可复制的读取器。
         */
        FrameReader(const FrameReader&) = delete;

        /**
         * @brief 禁止复制赋值读取器。
         * @param 1 不可复制的读取器。
         * @return 此操作已禁用，不会返回。
         */
        auto operator=(const FrameReader&) -> FrameReader& = delete;

        /**
         * @brief 查询是否设置了借用数据面。
         * @return 数据面指针非空时返回 true，否则返回 false。
         */
        [[nodiscard]] auto UsingPlane() const noexcept
            -> bool
        {
            return Plane_ != nullptr;
        }

        /**
         * @brief 读取下一条完整帧。
         * @return 等待结束后返回帧；字段开始前 EOF 返回 UnexpectedEof，
         *         命令无效且无已保存终态时返回 BadMessage。
         * @throws std::system_error 字段部分读取后遇到 EOF 或零进度、读取源缺失、底层返回超出缓冲的字节数，
         *         或其他非 EOF 传输失败时抛出；保留可用原生错误。
         * @throws std::bad_alloc 分配载荷缓冲失败时抛出。
         * @note 调用方须持有读取器至本次等待结束；底层读取协程抛出的异常向调用者传播。
         * @note 完整帧与同次读取的终态分两次交付；保存终态后不再读取底层。
         */
        [[nodiscard]] auto Read()
            -> Net::awaitable<std::expected<Frame, Error>>;

    private:
        /**
         * @brief 精确读取一个帧字段。
         * @param[out] Bytes 接收字段的缓冲，须保持有效至协程结束；失败时可能已有部分数据。
         * @return 字段读满时返回成功；未读满时返回传输终态或合成错误，
         *         读满时附带的终态留给后续字段。
         */
        [[nodiscard]] auto ReadExact(std::span<std::byte> Bytes)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 共享持有的下层传输。 */
        Prism::SharedIoTransport Stream_;
        /** @brief 独占持有的可选读取接口。 */
        std::unique_ptr<Prism::Transport::ByteStream> Fast_;
        /** @brief 优先读取的借用数据面。 */
        Prism::Transport::ByteStream* Plane_{nullptr};
        /** @brief 已观察到、供后续读取交付的终态。 */
        std::optional<Prism::Fault::Failure> Terminal_{};
    };

    /**
     * @brief 将拥有型帧构建为字节。
     * @param Value 按值移交的帧。
     * @return 完整帧字节；载荷超过长度字段上限时返回空缓冲。
     * @note 输出缓冲的分配异常向调用者传播。
     */
    [[nodiscard]] auto Encode(Frame Value)
        -> std::vector<std::byte>;

    /**
     * @brief 同步复制借用型帧到 owning wire 缓冲。
     * @param Value 借用型帧；函数不保留载荷引用。
     * @return 完整 wire 字节；载荷超出长度字段时返回空缓冲。
     * @details 不执行 I/O 或改变传输状态。
     * @note 输出缓冲的分配异常向调用者传播。
     */
    [[nodiscard]] auto EncodeView(FrameView Value)
        -> std::vector<std::byte>;

} // namespace Prism::Anytls
