/** @file DgramHelp.hpp @brief Trojan UDP 会话测试构造辅助。 */
#pragma once

#include <Prism/Protocols/Trojan/Datagram/DgramSess.hpp>

#include <memory>
#include <stdexcept>
#include <utility>

namespace Prism::Testing::TrojanDatagram
{
    /**
     * @brief 为测试 carrier 创建数据报会话。
     * @param Carrier 按值接收的载体共享 owner。
     * @param Options 按值接收的会话选项。
     * @return 创建成功的会话共享 owner。
     * @note fixture 被拒绝时抛出 std::logic_error。
     */
    [[nodiscard]] inline auto MakeSession(std::shared_ptr<Prism::Trojan::Dgram<>> Carrier,
                                          Prism::Trojan::DgramSess::Options Options)
        -> std::shared_ptr<Prism::Trojan::DgramSess>
    {
        auto Result = Prism::Trojan::DgramSess::Create(std::move(Carrier), std::move(Options));
        if (!Result)
        {
            throw std::logic_error("valid Trojan datagram test carrier was rejected");
        }
        return std::move(*Result);
    }
} // namespace Prism::Testing::TrojanDatagram
