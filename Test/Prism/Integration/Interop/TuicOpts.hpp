/**
 * @file TuicOpts.hpp
 * @brief TUIC 互操作程序的私有命令行选项与端点 API。
 */
#pragma once

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Tuic/Tuic.hpp>

namespace Prism::Testing::TuicInterop
{

    /** @brief 保存 TUIC 互操作程序的命令行选项。 */
    struct Options
    {
        /** @brief 选择客户端或服务端的模式名。 */
        std::string Mode{"server"};
        /** @brief 客户端目标或服务端监听地址文本。 */
        std::string Address{"127.0.0.1:19087"};
        /** @brief 测试认证使用的密码。 */
        std::string Password{"tuic_password"};
        /** @brief 是否执行数据报场景。 */
        bool Udp{false};
        /** @brief 测试认证使用的 UUID 字节。 */
        std::array<std::uint8_t, 16> Uuid{
            0x12, 0x3e, 0x45, 0x67, 0xe8, 0x9b, 0x12, 0xd3,
            0xa4, 0x56, 0x42, 0x66, 0x14, 0x17, 0x40, 0x00};
    };

    /** @brief 保存从地址文本拆分出的主机和端口。 */
    struct HostPort
    {
        /** @brief 拥有的主机文本。 */
        std::string Host;
        /** @brief 解析出的端口号。 */
        std::uint16_t Port{0};
    };

    /**
     * @brief 从参数对读取互操作选项。
     * @param Argc 参数总数。
     * @param Argv 进程参数数组，仅在解析期间借用。
     * @return 解析后的选项；UUID 格式无效时返回空。
     * @details 未识别的参数对会被忽略。
     */
    [[nodiscard]] auto ParseOptions(int Argc, char **Argv)
        -> std::optional<Options>;

    /**
     * @brief 将地址文本拆分为主机与端口。
     * @param Value 待拆分的地址文本。
     * @return 包含主机副本和端口的结果；拆分或端口解析失败时返回空。
     */
    [[nodiscard]] auto SplitHostPort(std::string_view Value)
        -> std::optional<HostPort>;

    /**
     * @brief 关闭 TUIC 数据报通道并等待相关活动排空。
     * @param Datagram 通道共享指针的引用，须保持有效直至协程完成。
     * @return 关闭和排空均成功时返回成功结果，否则返回首个错误。
     */
    auto CloseAndDrainTuicDgram(const Prism::Tuic::SharedDgram &Datagram)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

    /**
     * @brief 运行 TUIC 互操作服务端。
     * @param OptionsValue 按值接收的服务端选项。
     * @return 等待服务端结束后返回退出码。
     */
    auto RunServer(Options OptionsValue)
        -> boost::asio::awaitable<int>;

} // namespace Prism::Testing::TuicInterop
