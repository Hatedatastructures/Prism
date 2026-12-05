/** @file Encrypted.hpp @brief TLS读和有界完整writer，共享唯一engine与真实完成源。 */
#pragma once
#include <Prism/Transport/TlsStream.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Transport/Writer.hpp>

#include <boost/asio/ssl/context.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <string>

namespace Prism::Transport
{
    /**
     * @brief 持有 TLS 流和有界写入器的传输装饰层。
     * @details 读取直达 TLS 流，写入由唯一写入器排序。
     * @note 写半关闭发送本端 close_notify，保留读取方向。
     *       关闭受理不等于活动退休；调用方须等待相关活动排空并核验退休状态。
     *       握手超时后，调用方须完成排空再复用或销毁关联对象。
     */
    class Encrypted final : public IoCarrier
    {
    public:
        /** @brief TLS 流类型。 */
        using StreamType = Prism::Transport::TlsStream;
        /** @brief 共享持有的 TLS 流。 */
        using SharedStream = std::shared_ptr<StreamType>;
        /** @brief 默认握手期限。 */
        static constexpr auto DefaultHandshakeTimeout = std::chrono::seconds(30);

        /** @brief 成功握手后的协商信息。 */
        struct NegotiatedTlsInfo final
        {
            /** @brief 服务端名称；未取得时为空。 */
            std::string ServerName;
            /** @brief 协商的 ALPN；未取得时为空。 */
            std::string Alpn;
            /** @brief TLS 版本文本；未取得时为空。 */
            std::string Version;
            /** @brief 对端是否接受 ECH。 */
            bool EchAccepted{false};
        };

        /** @brief TLS 握手的本端角色。 */
        enum class HandshakeRole : std::uint8_t
        {
            /** @brief 服务端握手。 */
            Server,
            /** @brief 客户端握手。 */
            Client,
        };

        /** @brief 握手结果及尚由调用方处理的资源。 */
        struct HandshakeResult final
        {
            /** @brief 握手或失败后排空的错误；未失败时为成功值。 */
            Fault::Failure Failure;
            /** @brief 成功的 TLS 流；失败排空未完成时也可能保留该流。 */
            SharedStream Stream;
            /** @brief 失败且可移出时交回的底层载体。 */
            SharedIoCarrier Recovered;
            /** @brief 成功握手取得的协商信息。 */
            NegotiatedTlsInfo Negotiated;
        };

        /** @brief 一次 TLS 握手的输入。 */
        struct HandshakeRequest final
        {
            /** @brief 按值移交的底层载体。 */
            SharedIoCarrier Inbound;
            /** @brief 借用的 TLS 上下文；调用方须保活至返回的 TLS 流销毁。 */
            std::reference_wrapper<Net::ssl::context> Context;
            /** @brief 握手使用的绝对期限。 */
            std::chrono::steady_clock::time_point Deadline{std::chrono::steady_clock::now() +
                                                           DefaultHandshakeTimeout};
            /** @brief 本端握手角色。 */
            HandshakeRole Role{HandshakeRole::Server};
            /** @brief 客户端可发送的服务端名称；服务端须留空。 */
            std::string ServerName;
        };

        /**
         * @brief 使用现有 TLS 流构造载体。
         * @param Stream 按值持有的 TLS 流，不能为空。
         */
        explicit Encrypted(SharedStream Stream);
        /** @brief 释放本层持有的句柄；析构本身不等待活动排空。 */
        ~Encrypted() override;

        /**
         * @brief 获取本层及其依赖的组合活动。
         * @return 共享的活动句柄；流已移交后返回基类活动。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Contract::CarrAct> override;

        /**
         * @brief 借用当前 TLS 流的下层载体。
         * @return 下层载体指针；流已移交或下层不可用时为空。
         * @note 调用方须保活该下层载体；指针可能因移交而失效。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> IoCarrier* override;

        /**
         * @brief 借用当前 TLS 流的只读下层载体。
         * @return 下层载体指针；流已移交或下层不可用时为空。
         * @note 调用方须保活该下层载体；指针可能因移交而失效。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const IoCarrier* override;

        /**
         * @brief 借用当前 TLS 流。
         * @return 所持流的引用；调用方须确保流未移交并在使用期间有效。
         */
        [[nodiscard]] auto Stream() noexcept
            -> StreamType&;

        /**
         * @brief 借用当前 TLS 流的只读引用。
         * @return 所持流的引用；调用方须确保流未移交并在使用期间有效。
         */
        [[nodiscard]] auto Stream() const noexcept
            -> const StreamType&;

        /**
         * @brief 共享持有当前 TLS 流。
         * @return 流的共享指针；流已移交时为空。
         * @details 流状态须在原执行域访问。
         */
        [[nodiscard]] auto StreamOwner() const noexcept
            -> SharedStream;

        /**
         * @brief 原域停止全部发起者后排他移交 TLS 流。
         * @return 成功返回流；封止、流为空或活动未退出时返回错误并保留现有资源。
         */
        [[nodiscard]] auto ReleaseStream()
            -> std::expected<SharedStream, Fault::Failure>;

        /**
         * @brief 在 TLS 串行域预检实际载体是否提供原生叶。
         * @return 可取得原生叶时为 true，否则为 false。
         */
        [[nodiscard]] auto HasNativeDataPlane() noexcept
            -> bool;
        /**
         * @brief 在 TLS 串行域封止旧驱动并接入 TCP 叶。
         * @param Owner 按值持有载体直至激活或失败处理结束。
         * @return 等待激活完成；成功返回数据流，失败返回首因。
         * @note 失败时请求关闭并尝试排空，仍须核验真实退休。
         *       调用方等待两向退栈后释放端点，最终关闭仍由载体负责。
         */
        [[nodiscard]] static auto Activate(std::shared_ptr<Encrypted> Owner)
            -> Net::awaitable<std::expected<std::shared_ptr<ByteStream>, Fault::Failure>>;
        /**
         * @brief 借用当前 TLS 流作为中继数据面。
         * @return 成功返回借用流；TLS 流已移出时为空。
         * @details 调用方须保活本载体至借用流退出。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<ByteStream> override;

        /**
         * @brief 按指定角色和绝对期限执行 TLS 握手。
         * @param Request 按值接收载体及参数，Context 须保活至返回的 TLS 流销毁。
         * @return 等待握手及必要的失败排空，返回结果与尚需处理的资源。
         * @note 排空失败时结果仍持有 TLS 流，不代表资源已退休。
         */
        [[nodiscard]] static auto SslHandshake(HandshakeRequest Request)
            -> Net::awaitable<HandshakeResult>;

    protected:
        /**
         * @brief 将部分读取交给 TLS 流；流已移交时投递参数错误。
         * @param Buffer 借用的可写缓冲，须保持有效至完成处理返回。
         * @param Handler 接收读取字节数和失败原因的完成处理器。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override;
        /**
         * @brief 将借用写入交给有序写入器；流已移交时投递参数错误。
         * @param Buffer 借用的输入，须保持有效且不变至 Handler 开始。
         * @param Handler 接收累计写入字节数和失败原因的完成处理器。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override;
        /**
         * @brief 将 TLS 写半关闭排入写入器；流已移交时投递参数错误。
         * @param Handler 接收半关闭结果的完成处理器。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override;
        /**
         * @brief 请求写入器关闭底层；流已移交时不再关闭。
         * @return 请求受理或流已移交时成功，否则返回关闭请求的失败原因。
         * @note 成功不代表底层活动已退休。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override;
        /**
         * @brief 请求写入器取消在途操作；流已移交时不再取消。
         * @return 请求受理或流已移交时成功，否则返回取消请求的失败原因。
         * @note 取消请求不等于排空或最终关闭。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override;

    private:
        /**
         * @brief 从当前实际下层取得可直通的 TCP 叶。
         * @return 可用时返回共享句柄；流或下层不可用、没有原生叶时为空。
         */
        [[nodiscard]] auto NativeDataPlaneLeaf() noexcept
            -> std::shared_ptr<Reliable>;
        /**
         * @brief 在载体执行域封止并排空旧 I/O 后激活原生数据面。
         * @param Owner 按值持有的载体；须在其执行域内调用。
         * @return 激活成功返回数据流；原生叶、封止、排空或激活失败时返回原因。
         */
        [[nodiscard]] static auto ActivateOnExecutor(std::shared_ptr<Encrypted> Owner)
            -> Net::awaitable<std::expected<std::shared_ptr<ByteStream>, Fault::Failure>>;
        /**
         * @brief 将握手错误映射为领域失败，并区分证书验证失败。
         * @param Stream 同步借用的非空 TLS 流，用于读取证书验证状态。
         * @param Error 按值接收的原生握手错误。
         * @return 保留原生错误的领域失败值。
         */
        [[nodiscard]] static auto HandshakeFailure(const SharedStream& Stream,
                                                   boost::system::error_code Error)
            -> Fault::Failure;
        /**
         * @brief 复制成功握手后的 TLS 协商信息。
         * @param Stream 同步借用的非空 TLS 流。
         * @return 服务端名称、ALPN、版本和 ECH 接受状态的值副本。
         */
        [[nodiscard]] static auto ReadNegotiatedTlsInfo(const SharedStream& Stream)
            -> NegotiatedTlsInfo;
        /** @brief 共享持有的 TLS 流；成功移交后为空。 */
        SharedStream Stream_;
        /** @brief 按序提交 TLS 写入和半关闭的写入器；流移交后为空。 */
        std::shared_ptr<Writer> Writer_;
        /** @brief 汇集本层、写入器和 TLS 相关活动的共享句柄。 */
        std::shared_ptr<Contract::CarrAct> Activity_;
    };

    /**
     * @brief 构造持有 TLS 流的加密载体。
     * @param Stream 按值持有的 TLS 流，不能为空。
     * @return 新载体的共享指针；分配失败时抛出异常。
     */
    [[nodiscard]] auto MakeEncrypted(Encrypted::SharedStream Stream)
        -> SharedIoCarrier;
} // namespace Prism::Transport
