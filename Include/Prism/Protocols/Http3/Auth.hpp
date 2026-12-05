/**
 * @file Auth.hpp
 * @brief HTTP/3 帧引擎与协议适配器共享的传输值合同。
 * @details 认证策略与应用头由消费协议负责。
 */

#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <expected>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/Container.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Http3/HeaderCap.hpp>
#include <Prism/Protocols/Http3/Qpack.hpp>

namespace Prism::Quic
{
    class StreamProvider;
}

namespace Prism::Http3
{

    namespace Net = boost::asio;

    /**
     * @struct HeaderBlock
     * @brief 拥有字段和会话内存资源的 HTTP/3 头块。
     * @details Owner 先于 Fields 声明以确保析构顺序。
     */
    struct HeaderBlock final
    {
        /** @brief 字段名和值在预留字节区中的位置。 */
        struct FieldRange final
        {
            /** @brief 字段名的起始偏移。 */
            std::size_t NameOffset{0};
            /** @brief 字段名的字节数。 */
            std::size_t NameLength{0};
            /** @brief 字段值的起始偏移。 */
            std::size_t ValueOffset{0};
            /** @brief 字段值的字节数。 */
            std::size_t ValueLength{0};
        };

        /** @brief 头块预留的字节和字段索引存储。 */
        struct ReservedStorage final
        {
            /** @brief 字段名和值的预留字节区。 */
            std::array<std::byte, HeaderLimits::MaxHeaderSectionBytes> Bytes{};
            /** @brief 预留的字段位置索引。 */
            std::array<FieldRange, HeaderLimits::MaxHeaderFields> Fields{};
            /** @brief 已使用的预留字节数。 */
            std::size_t ByteCount{0};
            /** @brief 已使用的字段索引数。 */
            std::size_t FieldCount{0};
        };

        /** @brief 字段容器使用的共享内存资源。 */
        std::shared_ptr<Prism::Memory::SessionResource<>> Owner;
        /** @brief 已解码或待发送的拥有型头字段。 */
        Prism::Memory::Vector<Qpack::HeaderField> Fields;

        /**
         * @brief 创建头块并预留字段空间。
         * @param OwnerValue 非空的共享会话内存资源。
         * @throws std::invalid_argument 内存资源为空时抛出。
         */
        explicit HeaderBlock(std::shared_ptr<Prism::Memory::SessionResource<>> OwnerValue);

        /**
         * @brief 禁止复制头部存储。
         * @param 1 不可复制的对象。
         */
        HeaderBlock(const HeaderBlock &) = delete;

        /**
         * @brief 禁止复制赋值头部存储。
         * @param 1 不可复制的对象。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const HeaderBlock &)
            -> HeaderBlock & = delete;

        /**
         * @brief 移交头部存储。
         * @param 1 移出数据的对象。
         */
        HeaderBlock(HeaderBlock &&) noexcept = default;

        /**
         * @brief 禁止移动赋值头部存储。
         * @param 1 不可赋值的头部对象。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(HeaderBlock &&) noexcept
            -> HeaderBlock & = delete;

        /**
         * @brief 复制字段到头块并检查额度。
         * @param Name 字段名，调用期间保持有效。
         * @param Value 字段值，调用期间保持有效。
         * @return 追加成功时返回成功；超限、分配失败或其他异常时返回相应错误。
         * @warning 直接缩减 Fields 不重置追加索引；反复缩减并追加可能越界。
         * @note 复用头块时应调用 Clear 重置预留区。
         */
        [[nodiscard]] auto TryAppend(
            const std::string_view Name,
            const std::string_view Value) noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        /** @brief 清空头字段并重置预留区，不释放其固定容量。 */
        auto Clear() noexcept
            -> void;

        /**
         * @brief 统计字段名和值的字节总数。
         * @return 总字节数；超出头块额度时返回该额度加一。
         */
        [[nodiscard]] auto ByteSize() const noexcept
            -> std::size_t;

        /**
         * @brief 查询预留字节区容量。
         * @return 预留区的字节数；没有预留区时返回零。
         */
        [[nodiscard]] auto ReservedBytes() const noexcept
            -> std::size_t
        {
            if (!Storage_)
            {
                return 0;
            }
            return Storage_->Bytes.size();
        }

        /**
         * @brief 检查字段数量、大小和总量是否符合额度。
         * @return 全部符合时返回 true，否则返回 false。
         */
        [[nodiscard]] auto WithinLimits() const noexcept
            -> bool;

    private:
        /**
         * @brief 检查并返回头块所需的内存资源。
         * @param Value 按值接收的共享资源。
         * @return 非空的共享资源。
         * @throws std::invalid_argument 资源为空时抛出。
         */
        [[nodiscard]] static auto RequireOwner(
            std::shared_ptr<Prism::Memory::SessionResource<>> Value)
            -> std::shared_ptr<Prism::Memory::SessionResource<>>;

        /** @brief 独占持有的字段字节区和索引。 */
        std::unique_ptr<ReservedStorage> Storage_;
    };

    /** @brief HTTP/3 请求头和请求流 FIN。 */
    struct RequestHead final
    {
        /** @brief 拥有型请求头字段。 */
        HeaderBlock Headers;
        /** @brief 请求是否随头部结束。 */
        bool Fin{false};

        /**
         * @brief 创建请求头值。
         * @param HeadersValue 按值移交的头字段。
         * @param FinValue 请求是否随头部结束。
         */
        RequestHead(HeaderBlock HeadersValue, const bool FinValue)
            : Headers(std::move(HeadersValue)), Fin(FinValue)
        {
        }

        /**
         * @brief 禁止复制请求头。
         * @param 1 不可复制的对象。
         */
        RequestHead(const RequestHead &) = delete;

        /**
         * @brief 禁止复制赋值请求头。
         * @param 1 不可复制的对象。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const RequestHead &)
            -> RequestHead & = delete;

        /**
         * @brief 移交请求头。
         * @param 1 移出数据的对象。
         */
        RequestHead(RequestHead &&) noexcept = default;

        /**
         * @brief 移动赋值请求头。
         * @param 1 移出数据的对象。
         * @return 赋值后的当前对象。
         */
        auto operator=(RequestHead &&) noexcept
            -> RequestHead & = default;
    };

    /** @brief 带真实来源流 ID 的服务端请求事件。 */
    struct RequestEvent final
    {
        /** @brief 请求所属的流编号。 */
        std::int64_t StreamId{0};
        /** @brief 拥有型请求头。 */
        RequestHead Head;

        /**
         * @brief 创建请求事件。
         * @param StreamIdValue 请求所属的流编号。
         * @param HeadValue 按值移交的请求头。
         */
        RequestEvent(std::int64_t StreamIdValue, RequestHead HeadValue)
            : StreamId(StreamIdValue), Head(std::move(HeadValue))
        {
        }

        /**
         * @brief 禁止复制请求事件。
         * @param 1 不可复制的对象。
         */
        RequestEvent(const RequestEvent &) = delete;

        /**
         * @brief 禁止复制赋值请求事件。
         * @param 1 不可复制的对象。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const RequestEvent &)
            -> RequestEvent & = delete;

        /**
         * @brief 移交请求事件。
         * @param 1 移出数据的对象。
         */
        RequestEvent(RequestEvent &&) noexcept = default;

        /**
         * @brief 移动赋值请求事件。
         * @param 1 移出数据的对象。
         * @return 赋值后的当前对象。
         */
        auto operator=(RequestEvent &&) noexcept
            -> RequestEvent & = default;
    };

    /**
     * @brief 按值持有响应头、流 ID 和结束标记。
     * @details 接受提交后由会话持有头字段。
     * @note 会话确认带 FIN 输出或关闭时释放字段。
     * @note 因 HeaderBlock 不可复制，本类型只能移动。
     */
    struct ResponseHead final
    {
        /** @brief 响应所属的请求流 ID。 */
        std::int64_t StreamId{0};
        /** @brief HTTP 响应状态码。 */
        std::uint16_t Status{0};
        /** @brief 响应头字段及其存储。 */
        HeaderBlock Headers;
        /** @brief 响应头之后是否结束发送方向。 */
        bool Fin{false};

    };

    /** @brief 拥有一次读取结果的 HTTP/3 数据事件。 */
    struct DataEvent final
    {
        /** @brief 数据所属的流编号。 */
        std::int64_t StreamId{0};
        /** @brief 事件持有的数据字节。 */
        std::vector<std::byte> Data;
        /** @brief 对端是否同时结束发送方向。 */
        bool Fin{false};

        /**
         * @brief 创建数据事件。
         * @param StreamIdValue 数据所属的流编号。
         * @param DataValue 按值移交的数据字节。
         * @param FinValue 对端是否同时结束发送方向。
         */
        DataEvent(
            std::int64_t StreamIdValue,
            std::vector<std::byte> DataValue,
            const bool FinValue)
            : StreamId(StreamIdValue), Data(std::move(DataValue)), Fin(FinValue)
        {
        }

        /**
         * @brief 禁止复制数据事件。
         * @param 1 不可复制的对象。
         */
        DataEvent(const DataEvent &) = delete;

        /**
         * @brief 禁止复制赋值数据事件。
         * @param 1 不可复制的对象。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const DataEvent &)
            -> DataEvent & = delete;

        /**
         * @brief 移交数据事件。
         * @param 1 移出数据的对象。
         */
        DataEvent(DataEvent &&) noexcept = default;

        /**
         * @brief 移动赋值数据事件。
         * @param 1 移出数据的对象。
         * @return 赋值后的当前对象。
         */
        auto operator=(DataEvent &&) noexcept
            -> DataEvent & = default;
    };

    /** @brief 通用 HTTP/3 流重置事件。 */
    struct ResetEvent final
    {
        /** @brief 被重置的流编号。 */
        std::int64_t StreamId{0};
        /** @brief 映射后的重置原因。 */
        Prism::Fault::Code Error{Prism::Fault::Code::ProtocolError};
    };

    /** @brief 裸流方向。 */
    enum class StreamDirection : std::uint8_t
    {
        /** @brief 入站流。 */
        Inbound,
        /** @brief 出站流。 */
        Outbound,
    };

    /**
     * @brief 共享持有原生 QUIC 流的通用事件。
     * @details Opaque 模式下由协议层消费字节。
     */
    struct RawStreamEvent final
    {
        /** @brief 原生流 ID。 */
        std::int64_t StreamId{0};
        /** @brief 原生流的方向。 */
        StreamDirection Direction{StreamDirection::Inbound};
        /** @brief 共享持有的原生流提供者。 */
        std::shared_ptr<Prism::Quic::StreamProvider> Provider{};
    };

    /** @brief 服务端会话交付的请求、数据、重置或原生流事件。 */
    using ServerEvent = std::variant<RequestEvent, DataEvent, ResetEvent, RawStreamEvent>;

    /** @brief generic HTTP/3 会话输出承载模式。 */
    enum class StreamMode : std::uint8_t
    {
        /** @brief 由 HTTP/3 帧会话处理流。 */
        Http3,
        /** @brief 由协议处理器消费原生流字节。 */
        Opaque,
    };

    /** @brief handler 对一个输入事件的 typed 结果。 */
    struct SessionAction final
    {
        /** @brief 需要提交的可选响应头。 */
        std::optional<ResponseHead> Response;
        /** @brief 后续流数据的处理模式。 */
        StreamMode Mode{StreamMode::Http3};

        /** @brief 创建无响应、使用 HTTP/3 模式的动作。 */
        SessionAction() = default;

        /**
         * @brief 创建仅切换流处理模式的动作。
         * @param ModeValue 选定的流处理模式。
         */
        explicit SessionAction(StreamMode ModeValue) : Mode(ModeValue)
        {
        }

        /**
         * @brief 创建包含响应和流处理模式的动作。
         * @param ResponseValue 按值移交的响应头。
         * @param ModeValue 后续流数据的处理模式。
         */
        SessionAction(ResponseHead ResponseValue, StreamMode ModeValue = StreamMode::Http3)
            : Response(std::move(ResponseValue)), Mode(ModeValue)
        {
        }

        /**
         * @brief 禁止复制会话动作。
         * @param 1 不可复制的对象。
         */
        SessionAction(const SessionAction &) = delete;

        /**
         * @brief 禁止复制赋值会话动作。
         * @param 1 不可复制的对象。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const SessionAction &)
            -> SessionAction & = delete;

        /**
         * @brief 移交会话动作。
         * @param 1 移出数据的对象。
         */
        SessionAction(SessionAction &&) noexcept = default;

        /**
         * @brief 移动赋值会话动作。
         * @param 1 移出数据的对象。
         * @return 赋值后的当前对象。
         */
        auto operator=(SessionAction &&) noexcept
            -> SessionAction & = default;
    };

    /** @brief 异步处理服务端事件并返回后续动作的回调。 */
    using EventHandler = std::function<Net::awaitable<SessionAction>(ServerEvent)>;

} // namespace Prism::Http3
