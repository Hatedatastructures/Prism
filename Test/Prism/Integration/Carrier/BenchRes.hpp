/**
 * @file BenchRes.hpp
 * @brief 混合 carrier 基准统一的 owning 传输结果。
 */
#pragma once

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Restls/Restls.hpp>
#include <Prism/Protocols/Shadowtls/Types.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <expected>
#include <memory>
#include <concepts>
#include <utility>

namespace Prism::Tests::Integration::Layering
{
    /** @brief 基准中的载体所有权或传输错误。 */
    using TransportResult =
        std::expected<Prism::SharedIoCarrier, Prism::Fault::Failure>;

    /**
     * @brief 将协议错误码和连接转换为基准传输结果。
     * @tparam ConnectionType 可移交给载体指针的连接类型。
     * @param ErrorCode 协议操作结果。
     * @param ConnectionValue 待移交的连接。
     * @return 协议失败时返回映射后的错误，空连接返回 InvalidArgument，否则返回连接。
     */
    template <class ConnectionType>
    [[nodiscard]] inline auto ToTransportResult(
        Prism::Error ErrorCode,
        ConnectionType ConnectionValue)
        -> TransportResult
    {
        if (ErrorCode != Prism::Error::None)
        {
            return std::unexpected(Prism::Fault::FromNative(
                Prism::make_error_code(ErrorCode)));
        }
        if (!ConnectionValue)
        {
            return std::unexpected(Prism::Fault::Failure{
                Prism::Fault::Code::InvalidArgument});
        }
        return Prism::SharedIoCarrier(std::move(ConnectionValue));
    }

    /**
     * @brief 将 Restls 连接结果转换为基准传输结果。
     * @param Result 待转换的 Restls 结果。
     * @return 成功时移交连接，失败时返回映射后的错误。
     */
    [[nodiscard]] inline auto ToTransportResult(
        Prism::Restls::Result<Prism::Restls::SharedConn> Result)
        -> TransportResult
    {
        if (!Result)
        {
            return std::unexpected(Prism::Restls::ToFaultFailure(Result.error()));
        }
        return Prism::SharedIoCarrier(std::move(*Result));
    }

    /**
     * @brief 将 ShadowTLS 连接结果转换为基准传输结果。
     * @param Result 待转换的 ShadowTLS 结果。
     * @return 协议失败时返回映射后的错误，空连接返回 InvalidArgument，否则返回连接。
     */
    [[nodiscard]] inline auto ToTransportResult(
        Prism::Shadowtls::Result<Prism::Shadowtls::SharedConn> Result)
        -> TransportResult
    {
        if (!Result)
        {
            return std::unexpected(Prism::Shadowtls::ToFaultFailure(Result.error()));
        }
        if (!*Result)
        {
            return std::unexpected(Prism::Fault::Failure{
                Prism::Fault::Code::InvalidArgument});
        }
        return Prism::SharedIoCarrier(std::move(*Result));
    }

    /**
     * @brief 将拥有连接的结果转换为基准传输结果。
     * @tparam Value 可转换为载体或带有 Connection 成员的结果类型。
     * @param Result 待转换的结果。
     * @return 成功时移交连接，失败时保留原错误。
     */
    template <class Value>
    [[nodiscard]] inline auto ToTransportResult(
        std::expected<Value, Prism::Fault::Failure> Result)
        -> TransportResult
    {
        if (!Result)
        {
            return std::unexpected(Result.error());
        }
        if constexpr (std::convertible_to<Value, Prism::SharedIoCarrier>)
        {
            return Prism::SharedIoCarrier(std::move(*Result));
        }
        else if constexpr (requires(Value Owner) { Owner.Connection; })
        {
            return Prism::SharedIoCarrier(std::move(Result->Connection));
        }
        else
        {
            static_assert(std::convertible_to<Value, Prism::SharedIoCarrier>,
                          "Carrier factory result must own a Transmission");
        }
    }
}
