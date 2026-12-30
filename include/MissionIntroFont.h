#pragma once

#include <cstdint>

// Only the synchronous TelopStartTitleEvCall::Update -> Uix::SetText ->
// SetupFontGroup chain can opt a node into the selected subtitle font. The
// renderer subsequently uses the slot on the node, not this thread's state.
namespace MissionIntro
{
    struct Frame;
    inline Frame*& Current()
    {
        static thread_local Frame* active = nullptr;
        return active;
    }

    struct Frame
    {
        Frame* previous = Current();
        bool enabled;
        bool episode = false;
        bool singlePrefix = false;
        uint64_t nameId = 0;
        uint64_t subId = 0;
        uint64_t prefixId = 0;
        const char* title = nullptr;
        const char* prefix = nullptr;
        bool line[2]{};

        explicit Frame(bool active) : enabled(active) { Current() = this; }
        ~Frame() { Current() = previous; }
        Frame(const Frame&) = delete;
        Frame& operator=(const Frame&) = delete;
    };

    enum class Font { Unrelated, Original, Selected };

    inline Font NodeFont(uint32_t group, uint32_t name)
    {
        if (!Current())
            return Font::Unrelated;
        bool translated;
        if (group == 0x71051440) // UI_terop_start_txt, cmn-terop-sys-M
        {
            switch (name)
            {
            case 0x5BDEC5E0: case 0xEAE49757: translated = Current()->episode; break;
            case 0x6763A7F3: case 0x2FA885AA: translated = Current()->singlePrefix; break;
            default: return Font::Unrelated;
            }
        }
        else if (group == 0x6B30CABA) // UI_terop_start_txt, cmn-terop-sys-L
        {
            if (name != 0x975D2C7D && name != 0xD5F30D81)
                return Font::Unrelated;
            translated = Current()->title != nullptr;
        }
        else if (group == 0xDE0A9F0B) // UI_terop_location, sys-L
        {
            switch (name)
            {
            case 0xC58B36EA: case 0xF865F356: translated = Current()->line[0]; break;
            case 0x800072DE: case 0x4C9FEE38: translated = Current()->line[1]; break;
            default: return Font::Unrelated;
            }
        }
        else
            return Font::Unrelated;
        return Current()->enabled && translated ? Font::Selected : Font::Original;
    }

    // Cinematic nodes use native system-font measurements. Row distinguishes
    // repeated instances of the same InfoTypingText model.
    void SetNodeSlot(void* node, bool translated, unsigned row = 0);
    const char* StoryRowText(uint64_t key, const char* original);
    bool IsStoryRow(const void* line);

    inline const uint8_t* NumberStart(const uint8_t* src, const uint8_t* edge)
    {
        const auto digit = [](uint8_t c) { return c >= '0' && c <= '9'; };
        const auto number = [&](const uint8_t* p)
        {
            return digit(*p) || (p > src && (*p == ':' || *p == ',') && digit(p[-1]) && digit(p[1]));
        };
        if (number(edge))
            while (edge > src && number(edge - 1))
                --edge;
        return edge;
    }

    void ReplaceEnding(void* event, unsigned line);
    constexpr uint64_t kEpisodeFin = 0x34D48957DA05ull;
    bool Enabled();
    bool IsTranslatedLine(const char* source);
}
