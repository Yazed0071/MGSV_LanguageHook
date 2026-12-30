#pragma once

namespace SubtitleLanguagePolicy
{
    constexpr int kEnglish = 0;
    constexpr int kArabic = 6;
    constexpr int kRussian = 7;
    constexpr int kJapanese = 8;
    constexpr int kChinese = 9;
    constexpr int kKorean = 10;
    constexpr int kLanguageCount = 11;
    constexpr unsigned kFontSlot = 4; // Dedicated Arabic FFNT; live across other modes.

    constexpr bool Valid(int selected)
    {
        return selected >= kEnglish && selected < kLanguageCount;
    }

    constexpr bool CanRoute(int selected)
    {
        return Valid(selected) && selected != kEnglish;
    }

    constexpr int ResourceLanguage(int selected, bool subtitlesOnly)
    {
        return subtitlesOnly && CanRoute(selected) ? kEnglish : selected;
    }
}
