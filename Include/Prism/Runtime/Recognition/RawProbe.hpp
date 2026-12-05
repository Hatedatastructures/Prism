/**
 * @file RawProbe.hpp
 * @brief 单端口入口的明文/TLS ClientHello 探测结果。
 */
#pragma once

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Runtime/Recognition/Types.hpp>
#include <Prism/Runtime/Recognition/Tls.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <cstdint>
#include <memory>
#include <system_error>

namespace Prism::Recognition
{

    namespace Net = boost::asio;

    /** @brief 原始入站探测的分类。 */
    enum class RawIngressKind : std::uint8_t
    {
        /** @brief 输入按明文载体处理。 */
        Cleartext,
        /** @brief 已解析 TLS ClientHello。 */
        Tls,
        /** @brief 探测未接受该输入。 */
        Rejected,
    };

    /** @brief 原始入站探测所需的载体和预算。 */
    struct RawIngressProbeRequest final
    {
        /** @brief 按值持有的入站载体，不可为空。 */
        Prism::SharedIoCarrier Transport;
        /** @brief 探测超时；非正值表示不启用计时器。 */
        std::chrono::milliseconds Timeout{5000};
        /** @brief 供预读回放使用的共享字节池；为空时拒绝探测。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
    };

    /** @brief 原始入站分类、错误和回放载体。 */
    struct RawIngressProbeResult final
    {
        /** @brief 探测分类。 */
        RawIngressKind Kind{RawIngressKind::Rejected};
        /** @brief 探测的领域状态码。 */
        Prism::Fault::Code Code{Prism::Fault::Code::NotSupported};
        /** @brief 保留的原生错误。 */
        std::error_code NativeError{};
        /** @brief TLS 解析阶段的协议错误。 */
        Prism::Error ProtocolError{Prism::Error::None};
        /** @brief 结果持有的回放载体；失败时也可能有值。 */
        Prism::SharedIoCarrier Transport{};
        /** @brief TLS 探测得到的 ClientHello 特征。 */
        ClientHelloFeatures ClientHello{};
    };

    class ProbeBuf;

    /** @brief 执行原始入站的明文或 TLS 探测。 */
    class RawProbe final
    {
    public:
        /**
         * @brief 使用共享载体执行一次探测。
         * @param Request 按值接收的载体、超时和字节池。
         * @return 等待探测或超时结束，返回分类、错误及可用的回放载体。
         * @note 缺少字节池时仅尝试 Close，忽略其结果且不等待排空，并返回空载体；调用方须另持 owner。
         *       超时时先请求取消和关闭，再等待读取退栈；返回的非空载体由调用方负责最终关闭或重试关闭，并等待排空。
         */
        [[nodiscard]] static auto Run(RawIngressProbeRequest Request)
            -> Net::awaitable<RawIngressProbeResult>;

    private:
        /** @brief 构造拒绝结果所需的载体和错误。 */
        struct RejectedInput final
        {
            /** @brief 需要交还的载体，可为空。 */
            Prism::SharedIoCarrier Transport;
            /** @brief 拒绝的领域状态码。 */
            Prism::Fault::Code Code{Prism::Fault::Code::IoError};
            /** @brief 需要保留的原生错误。 */
            std::error_code NativeError{};
            /** @brief 需要保留的协议错误。 */
            Prism::Error ProtocolError{Prism::Error::None};
        };

        /**
         * @brief 读取前缀并检查是否为 TLS ClientHello。
         * @param Transport 按值持有的非空入站载体。
         * @param Buffer 按值持有的非空预读缓冲。
         * @return 等待读取和检查结束，返回分类、错误及回放载体。
         */
        [[nodiscard]] static auto Inspect(Prism::SharedIoCarrier Transport,
                                          std::shared_ptr<ProbeBuf> Buffer)
            -> Net::awaitable<RawIngressProbeResult>;

        /**
         * @brief 从错误和载体构造拒绝结果。
         * @param Input 按值接收的拒绝输入。
         * @return 包含输入错误和载体的拒绝结果。
         */
        [[nodiscard]] static auto Rejected(RejectedInput Input)
            -> RawIngressProbeResult;

        /**
         * @brief 将预读状态和失败值映射为领域状态码。
         * @param Status 预读状态。
         * @param Failure 调用期间借用的失败值。
         * @return 流结束为 Eof，预算耗尽或污染为 ProtocolError，超时为 Timeout；其余按失败值映射，无失败时为 IoError。
         */
        [[nodiscard]] static auto MapFill(const RecognitionStatus Status,
                                          const Prism::Fault::Failure& Failure) noexcept
            -> Prism::Fault::Code;
    };

} // namespace Prism::Recognition
