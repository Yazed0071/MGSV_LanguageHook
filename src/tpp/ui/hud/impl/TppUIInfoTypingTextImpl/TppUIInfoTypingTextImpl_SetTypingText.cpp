#include "pch.h"
#include <Windows.h>
#include <cstdint>
#include <cstring>
#include <string>
#include <cctype>
#include "MinHook.h"
#include "log.h"
#include "AddressSet.h"
#include "LanguageProfile.h"
#include "MissionIntroFont.h"
#include "SubtitleLanguageOverride.h"
#include <atomic>

namespace
{
    using IsArabLanguage_t = bool(__cdecl*)();
    using TppUIInfoTypingTextImpl_SetTypingText_t = bool(__fastcall*)(void* thisPtr);

    static IsArabLanguage_t gIsArabLanguage = nullptr;
    static TppUIInfoTypingTextImpl_SetTypingText_t gOrigSetTypingText = nullptr;
    static void* gTarget = nullptr;
}

/* Checks Arabic state safely. Takes no parameters. */
static bool IsArabicSafe()
{
    if (!gIsArabLanguage)
        return false;

    __try
    {
        return gIsArabLanguage();
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return false;
    }
}

/* Reads one byte safely. addr = source address, out = destination byte. */
static bool SafeReadU8(const void* addr, uint8_t& out)
{
    __try
    {
        out = *reinterpret_cast<const uint8_t*>(addr);
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        out = 0;
        return false;
    }
}

/* Reads a bounded c-string safely. src = source buffer, maxLen = max bytes, out = destination string. */
static bool SafeReadCString(const char* src, size_t maxLen, std::string& out)
{
    __try
    {
        if (!src || maxLen == 0)
        {
            out.clear();
            return false;
        }

        size_t len = 0;
        while (len < maxLen && src[len] != '\0')
            ++len;

        out.assign(src, len);
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        out.clear();
        return false;
    }
}

/* Writes a bounded c-string safely. dst = target buffer, dstSize = buffer size, src = source text. */
static bool SafeWriteCString(char* dst, size_t dstSize, const char* src)
{
    __try
    {
        if (!dst || dstSize == 0)
            return false;

        if (!src)
        {
            dst[0] = '\0';
            return true;
        }

        _snprintf_s(dst, dstSize, _TRUNCATE, "%s", src);
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return false;
    }
}

/* Trims ASCII whitespace from both ends. s = source string. */
static std::string TrimAscii(const std::string& s)
{
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start])) != 0)
        ++start;

    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1])) != 0)
        --end;

    return s.substr(start, end - start);
}

/* Returns true if the string is ASCII digits only. s = source string. */
static bool IsAsciiDigitsOnly(const std::string& s)
{
    if (s.empty())
        return false;

    for (char c : s)
    {
        if (!std::isdigit(static_cast<unsigned char>(c)))
            return false;
    }

    return true;
}

/* Rewrites "text 12" into "12 text". src = original row text. */
static std::string RewriteTrailingNumberToFront(const std::string& src)
{
    if (src.empty())
        return src;

    size_t end = src.size();
    while (end > 0 && std::isspace(static_cast<unsigned char>(src[end - 1])) != 0)
        --end;

    if (end == 0)
        return src;

    size_t numberStart = end;
    while (numberStart > 0 && std::isdigit(static_cast<unsigned char>(src[numberStart - 1])) != 0)
        --numberStart;

    if (numberStart == end)
        return src;

    if (numberStart == 0)
        return src;

    if (std::isspace(static_cast<unsigned char>(src[numberStart - 1])) == 0)
        return src;

    const std::string left = TrimAscii(src.substr(0, numberStart));
    const std::string right = src.substr(numberStart, end - numberStart);

    if (left.empty() || !IsAsciiDigitsOnly(right))
        return src;

    return right + " " + left;
}

/* Applies the Arabic row rewrite to one built row buffer. rowText = row buffer, rowIndex = row index for logging. */
static void ApplyArabicTypingRowFix(char* rowText, int rowIndex)
{
    if (!rowText)
        return;

    std::string before;
    if (!SafeReadCString(rowText, 200, before))
        return;

    const std::string after = RewriteTrailingNumberToFront(before);
    if (after == before)
        return;

    if (!SafeWriteCString(rowText, 200, after.c_str()))
        return;

    Log("[TppUIInfoTypingTextImpl::SetTypingText] row %d before: %s\n", rowIndex, before.c_str());
    Log("[TppUIInfoTypingTextImpl::SetTypingText] row %d after : %s\n", rowIndex, after.c_str());
}

/* Applies the Arabic fix to all active rows built by SetTypingText. thisPtr = TppUIInfoTypingTextImpl*. */
static void ApplyArabicTypingRows(void* thisPtr)
{
    if (!thisPtr)
        return;

    auto* base = reinterpret_cast<uint8_t*>(thisPtr);

    for (int i = 0; i < 5; ++i)
    {
        const size_t rowStride = 0x1E0;
        const size_t activeOffset = 0x70 + static_cast<size_t>(i) * rowStride;
        const size_t textOffset = 0xA0 + static_cast<size_t>(i) * rowStride;

        uint8_t active = 0;
        if (!SafeReadU8(base + activeOffset, active))
            continue;

        if (active == 0)
            continue;

        char* rowText = reinterpret_cast<char*>(base + textOffset);
        ApplyArabicTypingRowFix(rowText, i);
    }
}

namespace
{
    // In the native five-row table, the story scripts register two consecutive
    // 'lang' rows (4/5). The birthday date, standalone platform/location HUD
    // and mission continuation rows are different commands.
    constexpr size_t kInfoRowStride = 0x1E0;
    constexpr uint32_t kLangCommand = 0x52C62C72;
    constexpr uint64_t kMotherBase = 0x8695576C16EEull;
    constexpr uint64_t kQuietFirst = 0x7FEEA63B7C4Cull;
    constexpr uint64_t kQuietSecond = 0xDC9852DC2981ull;
    // UI_hud_trop_msncmn rows four and five, both foreground and shadow.
    constexpr uint32_t kStoryNodeNames[2][2] = {
        { 0x1DCDB7D9, 0x6D7D1932 }, { 0x73674AA2, 0x5A62083B }
    };
    std::atomic<const void*> gStoryRows[2]{};

    bool StoryPair(uint64_t first, uint64_t second)
    {
        if (first == kQuietFirst)
            return second == kQuietSecond;
        if (first != kMotherBase)
            return false;
        switch (second)
        {
        case 0x08EA51035546ull: // Room 101
        case 0xF793B33B46CDull: // Battle Gear hangar
        case 0x79B5A8990557ull: // Command Platform
        case 0x33B6A614015Full: // Medical Platform
        case 0x078EC2064E97ull: // R&D Platform
            return true;
        default:
            return false;
        }
    }

    bool ReadStoryRequest(uint8_t* self, uint64_t (&ids)[2], uint8_t* (&rows)[2], void* (&nodes)[2][2])
    {
        __try
        {
            const auto* info = *reinterpret_cast<const uint8_t* const*>(self + 0x48);
            bool eligible = info != nullptr;
            for (unsigned i = 0; i < 2; ++i)
            {
                rows[i] = self + 0x70 + (3 + i) * kInfoRowStride;
                nodes[i][0] = *reinterpret_cast<void**>(rows[i] + 0x20);
                nodes[i][1] = *reinterpret_cast<void**>(rows[i] + 0x28);
                if (!eligible)
                    continue;
                const auto* command = info + (3 + i) * 0x18;
                eligible = rows[i][0] == 1 && nodes[i][0] && nodes[i][1] &&
                           *reinterpret_cast<const uint32_t*>(command) == 1 &&
                           *reinterpret_cast<const uint32_t*>(command + 4) == kLangCommand;
                ids[i] = *reinterpret_cast<const uint64_t*>(command + 8) & 0xFFFFFFFFFFFFull;
                for (unsigned j = 0; eligible && j < 2; ++j)
                {
                    const auto* node = static_cast<const uint8_t*>(nodes[i][j]);
                    eligible = *reinterpret_cast<const uint32_t*>(node + 0x6C) == kStoryNodeNames[i][j] &&
                               *reinterpret_cast<const uint32_t*>(node + 0x9C) == 0x71051440;
                }
            }
            return eligible && StoryPair(ids[0], ids[1]);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }
    }

    void ApplyStoryRows(void* self)
    {
        uint64_t keys[2]{};
        uint8_t* rows[2]{};
        void* nodes[2][2]{};
        const char* labels[2]{};
        const bool pair = ReadStoryRequest(static_cast<uint8_t*>(self), keys, rows, nodes);
        bool translated = pair && RL_SelectedSubtitleFontReady();
        if (translated)
        {
            for (unsigned i = 0; i < 2; ++i)
            {
                const auto* source = reinterpret_cast<const char*>(rows[i] + 0x30);
                labels[i] = MissionIntro::StoryRowText(keys[i], source);
                if (!labels[i] || std::strlen(labels[i]) >= 200)
                    translated = false;
            }
        }
        for (unsigned i = 0; i < 2; ++i)
        {
            const void* previous = gStoryRows[i].exchange(translated ? rows[i] : nullptr);
            if (!translated && (!previous || previous != rows[i]))
                continue;
            if (translated)
                SafeWriteCString(reinterpret_cast<char*>(rows[i] + 0x30), 200, labels[i]);
            // SetTypingText fills the 200-byte source before any measurement.
            // State 1 of UpdateText counts the new UTF-8 text on the next tick.
            for (void* node : nodes[i])
                MissionIntro::SetNodeSlot(node, translated, 4 + i);
        }
    }
}

bool MissionIntro::IsStoryRow(const void* line)
{
    return line && (gStoryRows[0].load() == line || gStoryRows[1].load() == line) &&
           RL_ArabicSubtitleFontReady();
}

/* Hook for TppUIInfoTypingTextImpl::SetTypingText(this). */
static bool __fastcall hkTppUIInfoTypingTextImpl_SetTypingText(void* thisPtr)
{
    const bool result = gOrigSetTypingText ? gOrigSetTypingText(thisPtr) : false;

    if (result && thisPtr)
        ApplyStoryRows(thisPtr);
    if (IsArabicSafe())
        ApplyArabicTypingRows(thisPtr);

    return result;
}

/* Installs the SetTypingText Arabic hook. hGame = game module handle. */
bool InstallTppUIInfoTypingTextImplSetTypingTextArabicHook(HMODULE hGame)
{
    UNREFERENCED_PARAMETER(hGame);

    if (!gAddr.IsArabLanguage || !gAddr.TppUIInfoTypingTextImpl_SetTypingText)
    {
        Log("[TppUIInfoTypingTextImpl::SetTypingText] Missing address.\n");
        return false;
    }

    gIsArabLanguage = &RL_IsRightToLeft;
    gTarget = reinterpret_cast<void*>(gAddr.TppUIInfoTypingTextImpl_SetTypingText);
    if (!gTarget)
        return false;

    if (MH_CreateHook(
        gTarget,
        &hkTppUIInfoTypingTextImpl_SetTypingText,
        reinterpret_cast<LPVOID*>(&gOrigSetTypingText)) != MH_OK)
    {
        Log("[TppUIInfoTypingTextImpl::SetTypingText] MH_CreateHook failed.\n");
        return false;
    }

    if (MH_EnableHook(gTarget) != MH_OK)
    {
        Log("[TppUIInfoTypingTextImpl::SetTypingText] MH_EnableHook failed.\n");
        return false;
    }

    Log("[TppUIInfoTypingTextImpl::SetTypingText] Arabic hook enabled.\n");
    return true;
}

/* Removes the SetTypingText Arabic hook. */
void RemoveTppUIInfoTypingTextImplSetTypingTextArabicHook()
{
    if (gTarget)
    {
        MH_DisableHook(gTarget);
        MH_RemoveHook(gTarget);
        gTarget = nullptr;
    }

    gOrigSetTypingText = nullptr;
    gIsArabLanguage = nullptr;

    Log("[TppUIInfoTypingTextImpl::SetTypingText] Arabic hook removed.\n");
}
