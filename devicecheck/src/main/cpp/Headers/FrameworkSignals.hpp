#pragma once

#include "Protocol.hpp"

#include <jni.h>
#include <string>
#include <vector>

namespace FrameworkSignals
{
    uint64_t AddFrameworkSignals(JNIEnv* env, jobject context, Protocol::Builder& protocol);
}
