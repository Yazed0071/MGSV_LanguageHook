#pragma once

namespace DialogueLog
{
    enum class Font { Unrelated, Original, Arabic, Selected };
    Font FontForNode(const void* node);
}
