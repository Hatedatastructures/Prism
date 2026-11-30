/**
 * @file TlsOperationLayoutTest.cpp
 * @brief 断言 TLS 逻辑完成状态不扩大每次数据操作的固定对象。
 */
// Boost.Asio 必须先初始化 Windows socket/mutex 类型，再包含 SSL engine 操作头。
// clang-format off
#include <boost/asio.hpp>
#include <Prism/Transport/Detail/TlsOperations.hpp>
// clang-format on

#include <gtest/gtest.h>

#include <cstddef>

namespace
{
    namespace Net = boost::asio;
    namespace Detail = Prism::Transport::Detail;

    constexpr auto ReadOperationBytes = sizeof(Net::mutable_buffer) + sizeof(std::size_t);
    constexpr auto WriteOperationBytes = sizeof(Net::const_buffer) + sizeof(std::size_t);
} // namespace

TEST(TlsOperationLayoutTest, CompactStateKeepsBaselineObjectSize)
{
    using ReadOperation = Detail::TlsDataOperation<Net::mutable_buffer, true>;
    using WriteOperation = Detail::TlsDataOperation<Net::const_buffer, false>;

    EXPECT_EQ(sizeof(ReadOperation), ReadOperationBytes);
    EXPECT_EQ(sizeof(WriteOperation), WriteOperationBytes);
}
