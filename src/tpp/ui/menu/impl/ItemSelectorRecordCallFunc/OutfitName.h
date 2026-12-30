#pragma once

#include <cstdint>
#include <cstring>

namespace OutfitName
{
    // UI_itemselector_record, name layer only. Inventory rows reuse this model.
    inline const char* Read(uint8_t* node)
    {
        if (!node || *reinterpret_cast<uint32_t*>(node + 0x6C) != 0x4931982E)
            return nullptr;
        auto* root = node;
        for (int i = 0; i < 32; ++i)
        {
            auto* up = *reinterpret_cast<uint8_t**>(root + 0x10);
            if (!up)
                break;
            root = up;
        }
        if (*reinterpret_cast<uint32_t*>(root + 0x6C) != 0x67E36E40 ||
            *reinterpret_cast<uint32_t*>(node + 0x140) != 1)
            return nullptr;
        auto* units = *reinterpret_cast<const char***>(node + 0x138);
        return units ? units[0] : nullptr;
    }

    // Arabic pack uses visual-order presentation forms. Match the suit noun
    // at the end of the stored string, not the translated colour or pattern.
    inline bool IsSuit(const char* text)
    {
        if (!text || text[0] != '(')
            return false;
        constexpr char suit[] = " \xEF\xBA\x94\xEF\xBB\x9F\xEF\xBA\xAA\xEF\xBA\x91";
        const size_t n = strnlen(text, 256);
        return n < 256 && n >= sizeof(suit) && !memcmp(text + n + 1 - sizeof(suit), suit, sizeof(suit));
    }

    inline void Fit(uint8_t* node, bool rtl)
    {
        if (*reinterpret_cast<uint32_t*>(node + 0x6C) != 0x4931982E)
            return;
        const char* text = Read(node);
        auto& left = *reinterpret_cast<float*>(node + 0xE0);
        auto& width = *reinterpret_cast<float*>(node + 0xE8);
        // Keep the 36.1 right edge. Extend only into the empty top line,
        // from [20.1, 36.1] to [6.1, 36.1]. Leave the node transform alone.
        constexpr float extra = 14.0f / 160.0f;
        const bool expanded = left == -extra && width == 0.1f + extra;
        const bool want = rtl && node[0xD8] == 2 && IsSuit(text);
        if (expanded == want || (!expanded && (left != 0 || width != 0.1f ||
            *reinterpret_cast<float*>(node + 0xF0) != 160.0f)))
            return;
        left = want ? -extra : 0.0f;
        width = want ? 0.1f + extra : 0.1f;
        *reinterpret_cast<uint16_t*>(node + 0x90) |= 0x10;
    }
}
