/**
 * @file GtestMain.cpp
 * @brief Prism GoogleTest 程序入口。
 */

#include <gtest/gtest.h>

auto main(int argc, char** argv)
    -> int
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
