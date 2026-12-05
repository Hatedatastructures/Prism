/** @file ProtoTest.cpp @brief 生产识别状态诊断名称。 */
#include "Support.hpp"

TEST(RecognitionStatus, HasStableDiagnosticStrings)
{
    ExpectRecognitionStatusStrings<rec::RecognitionStatus>();
}
