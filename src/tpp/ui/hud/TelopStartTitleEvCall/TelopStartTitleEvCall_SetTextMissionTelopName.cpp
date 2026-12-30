#include "pch.h"
#include <Windows.h>
#include <cstdint>
#include <cstring>
#include "log.h"
#include "AddressSet.h"
#include "LanguageProfile.h"
#include "MissionIntroFont.h"
#include "SubtitleLanguageOverride.h"
#include <atomic>
#include <mutex>
#include <string>
#include <unordered_set>

namespace
{
    using IsArabLanguage_t = bool(__cdecl*)();
    using FoxSnprintf_t = int(__cdecl*)(char* dst, size_t dstSize, const char* fmt, ...);

    static IsArabLanguage_t gIsArabLanguage = nullptr;
    static FoxSnprintf_t gFoxSnprintf = nullptr;

    static uintptr_t gGameBase = 0;
    static uintptr_t gCallSite = 0;
    static uintptr_t gOrigTarget = 0;

    static uint8_t gOrigBytes[5] = {};
    static void* gThunkMem = nullptr;

    static constexpr uintptr_t IDA_IMAGE_BASE = 0x140000000ull;
    static constexpr uintptr_t REL32_RANGE = 0x70000000ull;

    static const char kFmt_D_S[] = "%d %s";
    using GetLangText_t = const char* (__fastcall*)(uint64_t);
    GetLangText_t gGetLangText = nullptr;
    std::atomic<bool> gIntroReady{false};
    // The typewriter keeps source pointers between frames. Intern only
    // strictly matched stock episode captions, never raw script text.
    std::mutex gEndingLock;
    std::unordered_set<std::string> gEndingLines;

    enum class Kind { Episode, Title, Prefix, Line, Ending, Platform };
    struct Entry
    {
        Kind kind;
        uint64_t id;
        const char* original;
        const char* arabic;
        uint64_t subId = 0; // nonzero only for verified name/sub pairs
    };
    constexpr Entry kIntroText[] = {
#include "MissionIntroText.inc"
    };

    struct TranslationRow
    {
        uint64_t id;
        const char* text[9]; // fre spa por ita ger rus jpn cht kor
    };
    constexpr TranslationRow kTranslations[] = {
#include "MissionIntroTranslations.inc"
    };

    constexpr bool MatchingCatalogs()
    {
        if (_countof(kIntroText) != _countof(kTranslations))
            return false;
        for (size_t i = 0; i < _countof(kIntroText); ++i)
            if (kIntroText[i].id != kTranslations[i].id)
                return false;
        return true;
    }
    static_assert(MatchingCatalogs(), "Regenerate both mission card catalogs together");

    const char* Localized(const Entry& entry, int language)
    {
        if (language == 6)
            return entry.arabic;
        if (language <= 0 || language > 10)
            return nullptr;
        const auto& row = kTranslations[&entry - kIntroText];
        return row.text[language < 6 ? language - 1 : language - 2];
    }

    // GetLangText serves the selected interface bank. Never replace a
    // custom mission or translation that happens to reuse a stock key.
    const char* Translate(Kind kind, uint64_t id, const char* text)
    {
        if (!text || !*text)
            return nullptr;
        for (const auto& entry : kIntroText)
        {
            if (entry.kind == kind && entry.id == (id & 0xFFFFFFFFFFFFull))
                return std::strcmp(text, entry.original) == 0 ? Localized(entry, RL_SelectedSubtitleLanguage()) : nullptr;
        }
        return nullptr;
    }

    using TitleKey = uint64_t*(__fastcall*)(uint64_t*, uint16_t, uint16_t, bool);
    using PrefixKey = uint64_t*(__fastcall*)(uint64_t*, uint16_t);
    using SetCardText = void(__fastcall*)(void*, void*, const char*, bool);
    TitleKey gTitleKey = nullptr;
    PrefixKey gPrefixKey = nullptr;
    bool (__fastcall* gIsEnglish)() = nullptr;
    void (__fastcall* gSetVisible)(void*, bool) = nullptr;
    SetCardText gSetTitleText = nullptr;
    constexpr uint64_t kNoPrefix = 0xB8A0BF169F98ull;
    constexpr uint64_t kKeyMask = 0xFFFFFFFFFFFFull;

    // Capture the game's actual pair, including the state-dependent FOB
    // variants. The two title keys and prefix share one native scratch slot.
    uint64_t* __fastcall CaptureTitle(uint64_t* out, uint16_t location, uint16_t mission, bool sub)
    {
        auto* key = gTitleKey(out, location, mission, sub);
        auto* frame = MissionIntro::Current();
        if (key && frame && frame->enabled)
            (sub ? frame->subId : frame->nameId) = *key;
        return key;
    }

    uint64_t* __fastcall CapturePrefix(uint64_t* out, uint16_t mission)
    {
        auto* result = gPrefixKey(out, mission);
        auto* frame = MissionIntro::Current();
        if (out && frame && frame->enabled)
            frame->prefixId = *out;
        return result;
    }

    // Only this card's English layout test changes. Verify all three
    // inputs before the game decides which nodes to populate or hide.
    bool __fastcall IntroIsEnglish()
    {
        const bool english = gIsEnglish();
        auto* frame = MissionIntro::Current();
        if (!english || !frame || !frame->enabled)
            return english;

        frame->title = frame->prefix = nullptr;
        frame->singlePrefix = false;
        const auto nameId = frame->nameId & kKeyMask;
        const auto subId = frame->subId & kKeyMask;
        if (!nameId || !subId)
            return true;
        for (const auto& entry : kIntroText)
        {
            if (entry.kind != Kind::Title || entry.id != nameId || entry.subId != subId)
                continue;
            const auto matches = [&](uint64_t id)
            {
                const char* text = gGetLangText(id);
                return text && std::strcmp(text, entry.original) == 0;
            };
            if (!matches(frame->nameId) || !matches(frame->subId))
                return true;
            const char* title = Localized(entry, RL_SelectedSubtitleLanguage());
            if (!title)
                return true;
            const bool single = std::strcmp(title, entry.original) == 0;
            if ((frame->prefixId & kKeyMask) != kNoPrefix)
            {
                const char* stock = gGetLangText(frame->prefixId);
                const char* prefix = Translate(Kind::Prefix, frame->prefixId, stock);
                if (!prefix || std::strlen(prefix) + 1 + std::strlen(title) >= 0x78)
                    return true;
                frame->prefix = prefix;
                frame->singlePrefix = single && std::strcmp(prefix, stock) != 0;
            }
            // Identical localized and English names share the original
            // single row. Its optional prefix still follows the selected bank.
            frame->title = single ? nullptr : title;
            return single;
        }
        return true;
    }

    template<Kind kind, unsigned line = 0>
    const char* __fastcall IntroLookup(uint64_t id)
    {
        auto* frame = MissionIntro::Current();
        if (frame && frame->enabled)
        {
            // Leave both smaller name_mission lookups and the native
            // formatter untouched. It adds any dynamic prefix once.
            if (kind == Kind::Title && frame->title && id == frame->subId)
                return frame->title;
            if (kind == Kind::Prefix && frame->prefix && id == frame->prefixId)
                return frame->prefix;
        }
        const char* original = gGetLangText(id);
        if (kind == Kind::Line && frame && frame->enabled)
        {
            // The game keeps this pointer for its later typewriter frames.
            // All generated strings have static storage.
            const char* translated = Translate(kind, id, original);
            frame->line[line] = translated != nullptr;
            return translated ? translated : original;
        }
        return original;
    }

    void __fastcall SetTitleText(void* node, void* units, const char* text, bool fit)
    {
        // A previous English or custom title can leave both large nodes
        // hidden. Restore just their visibility bit, never the animation.
        const auto* frame = MissionIntro::Current();
        if (node && frame && frame->enabled && frame->title)
            gSetVisible(node, true);
        gSetTitleText(node, units, text, fit);
    }
}

const char* MissionIntro::StoryRowText(uint64_t key, const char* original)
{
    if (const char* area = Translate(Kind::Line, key, original))
        return area;
    return Translate(Kind::Platform, key, original);
}

bool MissionIntro::Enabled()
{
    return gIntroReady.load() && RL_SelectedSubtitleFontReady();
}

bool MissionIntro::IsTranslatedLine(const char* source)
{
    if (!source)
        return false;
    const int language = RL_SelectedSubtitleLanguage();
    for (const auto& entry : kIntroText)
        if (entry.kind == Kind::Line && source == Localized(entry, language))
            return true;
    std::lock_guard<std::mutex> lock(gEndingLock);
    for (const auto& item : gEndingLines)
        if (source == item.c_str())
            return true;
    return false;
}

static __forceinline uintptr_t ToRuntimeVA(HMODULE hGame, uintptr_t absVa)
{
    return reinterpret_cast<uintptr_t>(hGame) + (absVa - IDA_IMAGE_BASE);
}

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

static uintptr_t ResolveRelCallTarget(uintptr_t callSite)
{
    if (!callSite || *reinterpret_cast<uint8_t*>(callSite) != 0xE8)
        return 0;

    const int32_t rel = *reinterpret_cast<int32_t*>(callSite + 1);
    return callSite + 5 + static_cast<intptr_t>(rel);
}

static bool WriteMemory(void* dst, const void* src, size_t len)
{
    DWORD oldProt = 0;
    if (!VirtualProtect(dst, len, PAGE_EXECUTE_READWRITE, &oldProt))
        return false;

    std::memcpy(dst, src, len);
    FlushInstructionCache(GetCurrentProcess(), dst, len);
    VirtualProtect(dst, len, oldProt, &oldProt);
    return true;
}

static void* AllocNear(uintptr_t nearTo, size_t size)
{
    SYSTEM_INFO si{};
    GetSystemInfo(&si);

    const size_t gran = si.dwAllocationGranularity;
    const uintptr_t minAddr = (nearTo > REL32_RANGE) ? (nearTo - REL32_RANGE) : 0;
    const uintptr_t maxAddr = nearTo + REL32_RANGE;

    uintptr_t start = nearTo & ~(uintptr_t)(gran - 1);

    auto tryAllocAt = [&](uintptr_t addr) -> void*
        {
            MEMORY_BASIC_INFORMATION mbi{};
            if (!VirtualQuery(reinterpret_cast<void*>(addr), &mbi, sizeof(mbi)))
                return nullptr;

            if (mbi.State != MEM_FREE)
                return nullptr;

            const uintptr_t regionBase = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
            const size_t regionSize = mbi.RegionSize;

            if (addr < regionBase)
                return nullptr;

            const size_t offset = static_cast<size_t>(addr - regionBase);
            if (offset + size > regionSize)
                return nullptr;

            return VirtualAlloc(reinterpret_cast<void*>(addr), size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        };

    for (uintptr_t addr = start; addr >= minAddr;)
    {
        void* p = tryAllocAt(addr);
        if (p)
            return p;

        if (addr < gran)
            break;

        addr -= gran;
    }

    for (uintptr_t addr = start + gran; addr <= maxAddr;)
    {
        void* p = tryAllocAt(addr);
        if (p)
            return p;

        if (addr > maxAddr - gran)
            break;

        addr += gran;
    }

    return nullptr;
}

static int __cdecl EpisodeSnprintf_Wrapper(char* dst, size_t dstSize, const char* fmt, const char* episodeText, int episodeNum)
{
    if (!gFoxSnprintf)
        return 0;

    auto* frame = MissionIntro::Current();
    if (frame && frame->enabled && dstSize == 0x28)
    {
        const char* value = Translate(Kind::Episode, 0x72B50D79853Bull, episodeText);
        frame->episode = value != nullptr;
        if (value)
            return RL_UsesArabicSubtitleLayout() ? gFoxSnprintf(dst, dstSize, kFmt_D_S, episodeNum, value)
                                                  : gFoxSnprintf(dst, dstSize, fmt, value, episodeNum);
    }
    if (!IsArabicSafe())
        return gFoxSnprintf(dst, dstSize, fmt, episodeText, episodeNum);

    return gFoxSnprintf(dst, dstSize, kFmt_D_S, episodeNum, episodeText);
}

static bool PatchCallToThunk(uintptr_t callSite, uintptr_t thunkAddr)
{
    const int64_t rel64 = static_cast<int64_t>(thunkAddr) - static_cast<int64_t>(callSite + 5);
    if (rel64 < INT32_MIN || rel64 > INT32_MAX)
        return false;

    uint8_t patch[5]{};
    patch[0] = 0xE8;
    *reinterpret_cast<int32_t*>(&patch[1]) = static_cast<int32_t>(rel64);

    return WriteMemory(reinterpret_cast<void*>(callSite), patch, sizeof(patch));
}

namespace
{
    enum Target { TitleKeyCall, PrefixKeyCall, EnglishCall, LookupCall, SetTextCall };
    struct IntroCall
    {
        intptr_t offset;
        uintptr_t replacement;
        Target target;
        uint8_t saved[5]{};
    };

    // All offsets are relative to the existing episode formatter at EN
    // 1408A9219 / JP 1408A9149. Both JP 1.0.15.4 variants use this layout.
    // Verify each native call target before replacing any of them.
    IntroCall gIntroCalls[] = {
        { -0x078, reinterpret_cast<uintptr_t>(&CaptureTitle), TitleKeyCall },
        { -0x058, reinterpret_cast<uintptr_t>(&CaptureTitle), TitleKeyCall },
        {  0x0B6, reinterpret_cast<uintptr_t>(&CapturePrefix), PrefixKeyCall },
        {  0x0BB, reinterpret_cast<uintptr_t>(&IntroIsEnglish), EnglishCall },
        {  0x1C5, reinterpret_cast<uintptr_t>(&IntroLookup<Kind::Title>), LookupCall }, // sub_mission
        {  0x211, reinterpret_cast<uintptr_t>(&IntroLookup<Kind::Prefix>), LookupCall },
        {  0x249, reinterpret_cast<uintptr_t>(&SetTitleText), SetTextCall },
        {  0x25E, reinterpret_cast<uintptr_t>(&SetTitleText), SetTextCall },
        {  0x92E, reinterpret_cast<uintptr_t>(&IntroLookup<Kind::Line, 0>), LookupCall }, // date_mission
        {  0x981, reinterpret_cast<uintptr_t>(&IntroLookup<Kind::Line, 1>), LookupCall }, // area_mission
        {  0xBC5, reinterpret_cast<uintptr_t>(&IntroLookup<Kind::Line, 0>), LookupCall }, // script key 0
        {  0xC17, reinterpret_cast<uintptr_t>(&IntroLookup<Kind::Line, 1>), LookupCall }, // script key 1
    };
    size_t gIntroInstalled = 0;

    // UI_sys_end_continue, used by the prologue and ending packs, is
    // separate from the keyed CallMissionTelopTyping transition.
    SetCardText gSetCardText = nullptr;
    constexpr uint64_t kContinuedKey = 0x064878308C9Cull;
    constexpr uintptr_t kContinuedOffset = 0x2067C;
    uint8_t gContinuedOriginal[5]{};

    void __fastcall SetContinued(void* node, void* units, const char* text, bool fit)
    {
        if (node && *reinterpret_cast<const uint32_t*>(static_cast<uint8_t*>(node) + 0x6C) == 0x1FE002D4)
        {
            const char* value = RL_SelectedSubtitleFontReady() ? Translate(Kind::Line, kContinuedKey, text) : nullptr;
            MissionIntro::SetNodeSlot(node, value != nullptr);
            if (value)
                text = value;
        }
        gSetCardText(node, units, text, fit);
    }

    const char* EndingText(const char* original)
    {
        if (!original || !gGetLangText || std::strncmp(original, "Episode ", 8) != 0)
            return nullptr;
        const auto id = MissionIntro::kEpisodeFin;
        const char* format = Translate(Kind::Ending, id, gGetLangText(id));
        if (!format)
            return nullptr;
        const char* name = original + 8;
        if (*name < '0' || *name > '9')
            return nullptr;
        int number = *name++ - '0';
        if (number && *name >= '0' && *name <= '9')
            number = number * 10 + *name++ - '0';
        if (number > 50 || std::strncmp(name, ": ", 2) != 0)
            return nullptr;
        name += 2;

        const int language = RL_SelectedSubtitleLanguage();
        const char* prefix = nullptr;
        for (const auto& entry : kIntroText)
        {
            if (entry.kind != Kind::Prefix)
                continue;
            const size_t length = std::strlen(entry.original);
            if (std::strncmp(name, entry.original, length) == 0 && name[length] == ' ')
            {
                prefix = Localized(entry, language);
                if (!prefix)
                    return nullptr;
                name += length + 1;
                break;
            }
        }

        // The results screen formats sub_mission_* in its own 120-byte buffer.
        // Resolve only complete stock spellings, leaving that buffer untouched.
        for (const auto& entry : kIntroText)
        {
            if (entry.kind != Kind::Title || std::strcmp(entry.original, "UNTITLED MISSION") == 0 ||
                std::strcmp(name, entry.original) != 0)
                continue;
            const auto* translated = Localized(entry, language);
            if (!translated)
                return nullptr;
            std::string title(translated);
            if (prefix)
            {
                if (RL_UsesArabicSubtitleLayout())
                    title.append(" ").append(prefix);
                else
                    title.insert(0, " ").insert(0, prefix);
            }
            char line[300]{};
            const int n = gFoxSnprintf(line, sizeof(line), format, number, title.c_str());
            if (n <= 0 || static_cast<size_t>(n) >= sizeof(line))
                return nullptr;
            std::lock_guard<std::mutex> lock(gEndingLock);
            return gEndingLines.emplace(line).first->c_str();
        }
        return nullptr;
    }

    bool WriteThunk(uintptr_t address, uintptr_t replacement)
    {
        uint8_t thunk[12] = { 0x48, 0xB8 };
        std::memcpy(thunk + 2, &replacement, sizeof(replacement));
        thunk[10] = 0xFF;
        thunk[11] = 0xE0;
        return WriteMemory(reinterpret_cast<void*>(address), thunk, sizeof(thunk));
    }

    bool InstallContinuedCall(HMODULE game)
    {
        if (!gAddr.SetTextForModelNodeText)
            return false;
        // EN 1408C9895 / JP 1408C97C5. Check the embedded language key
        // and the exact text setter, never the other caller of this key.
        const auto site = gCallSite + kContinuedOffset;
        const auto start = reinterpret_cast<const uint8_t*>(site - 0x1D);
        const auto target = ToRuntimeVA(game, gAddr.SetTextForModelNodeText);
        if (start[0] != 0x48 || start[1] != 0xB9 || std::memcmp(start + 2, &kContinuedKey, 8) != 0 ||
            ResolveRelCallTarget(site) != target)
            return false;
        const auto thunk = reinterpret_cast<uintptr_t>(gThunkMem) + 16 * (1 + _countof(gIntroCalls));
        std::memcpy(gContinuedOriginal, reinterpret_cast<void*>(site), 5);
        gSetCardText = reinterpret_cast<SetCardText>(target);
        if (WriteThunk(thunk, reinterpret_cast<uintptr_t>(&SetContinued)) && PatchCallToThunk(site, thunk))
            return true;
        gSetCardText = nullptr;
        return false;
    }

    void RemoveIntroCalls()
    {
        gIntroReady.store(false);
        if (gSetCardText)
        {
            WriteMemory(reinterpret_cast<void*>(gCallSite + kContinuedOffset), gContinuedOriginal, 5);
            gSetCardText = nullptr;
        }
        while (gIntroInstalled)
        {
            const auto& call = gIntroCalls[--gIntroInstalled];
            WriteMemory(reinterpret_cast<void*>(gCallSite + call.offset), call.saved, sizeof(call.saved));
        }
        gGetLangText = nullptr;
        gTitleKey = nullptr;
        gPrefixKey = nullptr;
        gIsEnglish = nullptr;
        gSetVisible = nullptr;
        gSetTitleText = nullptr;
    }

    bool InstallIntroCalls(HMODULE game)
    {
        if (!gAddr.GetLangText || !gAddr.SetTextForModelNodeText || !gThunkMem)
            return false;
        const bool jp = gAddr.SetTextMissionTelopNameEpisodeSnprintfCall == 0x1408A9149ull;
        const uintptr_t targets[] = {
            ToRuntimeVA(game, jp ? 0x1409130A0ull : 0x1409131C0ull),
            ToRuntimeVA(game, jp ? 0x140913000ull : 0x140913120ull),
            ToRuntimeVA(game, jp ? 0x140915BA0ull : 0x140915CC0ull),
            ToRuntimeVA(game, gAddr.GetLangText),
            ToRuntimeVA(game, gAddr.SetTextForModelNodeText),
        };
        const auto visible = ToRuntimeVA(game, jp ? 0x140025330ull : 0x1400252E0ull);
        if (ResolveRelCallTarget(gCallSite + 0xCE) != visible ||
            ResolveRelCallTarget(gCallSite + 0xDD) != visible ||
            ResolveRelCallTarget(gCallSite + 0x167) != targets[LookupCall] ||
            ResolveRelCallTarget(gCallSite + 0x1AC) != targets[LookupCall] ||
            ResolveRelCallTarget(gCallSite + 0x20A) != gOrigTarget ||
            ResolveRelCallTarget(gCallSite + 0x234) != gOrigTarget)
            return false;
        for (auto& call : gIntroCalls)
        {
            const uintptr_t site = gCallSite + call.offset;
            if (ResolveRelCallTarget(site) != targets[call.target])
                return false;
            std::memcpy(call.saved, reinterpret_cast<void*>(site), sizeof(call.saved));
        }
        gTitleKey = reinterpret_cast<TitleKey>(targets[TitleKeyCall]);
        gPrefixKey = reinterpret_cast<PrefixKey>(targets[PrefixKeyCall]);
        gIsEnglish = reinterpret_cast<decltype(gIsEnglish)>(targets[EnglishCall]);
        gGetLangText = reinterpret_cast<GetLangText_t>(targets[LookupCall]);
        gSetTitleText = reinterpret_cast<SetCardText>(targets[SetTextCall]);
        gSetVisible = reinterpret_cast<decltype(gSetVisible)>(visible);
        for (const auto& call : gIntroCalls)
        {
            const uintptr_t thunk = reinterpret_cast<uintptr_t>(gThunkMem) + 16 * (1 + gIntroInstalled);
            if (!WriteThunk(thunk, call.replacement) || !PatchCallToThunk(gCallSite + call.offset, thunk))
            {
                RemoveIntroCalls();
                return false;
            }
            ++gIntroInstalled;
        }
        gIntroReady.store(true);
        return true;
    }
}

void MissionIntro::ReplaceEnding(void* event, unsigned line)
{
    auto* frame = Current();
    if (!event || line >= 2 || !frame || !frame->enabled || !gSetCardText)
        return;
    auto* base = static_cast<uint8_t*>(event);
    auto& source = *reinterpret_cast<const char**>(base + 0x1A8 + line * 8);
    auto* node = *reinterpret_cast<void**>(base + 0x130 + line * 8);
    if (!node || base[0x18B] != 0x0C)
        return;
    const char* translated = EndingText(source);
    if (!translated)
        return;
    int length = 0;
    for (auto p = translated; *p; ++p)
        if ((*p & 0xC0) != 0x80)
            ++length;
    source = translated;
    *reinterpret_cast<int*>(base + 0x198 + line * 8) = length;
    frame->line[line] = true;
    // Native state 0x0B has hidden the node. Re-measure the translated
    // text before 0x0C positions it, using its original system palette.
    gSetCardText(node, base + 0x2C0 + line * 0x20, translated, true);
}

bool InstallSetTextMissionTelopNameArabicEpisodeFormatHook(HMODULE hGame)
{
    if (!hGame)
        return false;

    if (gThunkMem)
        return true;

    gGameBase = reinterpret_cast<uintptr_t>(hGame);

    gIsArabLanguage = &RL_IsRightToLeft;

    gCallSite =
        ToRuntimeVA(hGame, gAddr.SetTextMissionTelopNameEpisodeSnprintfCall);

    if (!gIsArabLanguage || !gCallSite)
    {
        Log("[tpp::ui::hud::TelopStartTitleEvCall::SetTextMissionTelopName] Resolve failed.\n");
        return false;
    }

    if (*reinterpret_cast<uint8_t*>(gCallSite) != 0xE8)
    {
        Log("[tpp::ui::hud::TelopStartTitleEvCall::SetTextMissionTelopName] Callsite is not E8.\n");
        return false;
    }

    std::memcpy(gOrigBytes, reinterpret_cast<void*>(gCallSite), sizeof(gOrigBytes));

    gOrigTarget = ResolveRelCallTarget(gCallSite);
    if (!gOrigTarget)
    {
        Log("[tpp::ui::hud::TelopStartTitleEvCall::SetTextMissionTelopName] ResolveRelCallTarget failed.\n");
        return false;
    }

    gFoxSnprintf = reinterpret_cast<FoxSnprintf_t>(gOrigTarget);

    gThunkMem = AllocNear(gCallSite, 0x1000);
    if (!gThunkMem)
    {
        WriteMemory(reinterpret_cast<void*>(gCallSite), gOrigBytes, sizeof(gOrigBytes));
        Log("[tpp::ui::hud::TelopStartTitleEvCall::SetTextMissionTelopName] AllocNear failed.\n");
        return false;
    }

    if (!WriteThunk(reinterpret_cast<uintptr_t>(gThunkMem), reinterpret_cast<uintptr_t>(&EpisodeSnprintf_Wrapper)))
    {
        VirtualFree(gThunkMem, 0, MEM_RELEASE);
        gThunkMem = nullptr;
        WriteMemory(reinterpret_cast<void*>(gCallSite), gOrigBytes, sizeof(gOrigBytes));
        Log("[tpp::ui::hud::TelopStartTitleEvCall::SetTextMissionTelopName] Write thunk failed.\n");
        return false;
    }

    if (!PatchCallToThunk(gCallSite, reinterpret_cast<uintptr_t>(gThunkMem)))
    {
        VirtualFree(gThunkMem, 0, MEM_RELEASE);
        gThunkMem = nullptr;
        WriteMemory(reinterpret_cast<void*>(gCallSite), gOrigBytes, sizeof(gOrigBytes));
        Log("[tpp::ui::hud::TelopStartTitleEvCall::SetTextMissionTelopName] Patch call failed.\n");
        return false;
    }

    if (!InstallIntroCalls(hGame))
        Log("[MissionIntro] Unrecognized card calls. Keeping native cinematic text in Subtitles Only.\n");
    else if (!InstallContinuedCall(hGame))
        Log("[MissionIntro] Standalone continuation card did not match. Keeping its native text.\n");
    Log("[tpp::ui::hud::TelopStartTitleEvCall::SetTextMissionTelopName] Arabic episode format hook enabled.\n");
    return true;
}

void RemoveSetTextMissionTelopNameArabicEpisodeFormatHook()
{
    RemoveIntroCalls();
    if (gCallSite)
        WriteMemory(reinterpret_cast<void*>(gCallSite), gOrigBytes, sizeof(gOrigBytes));

    if (gThunkMem)
    {
        VirtualFree(gThunkMem, 0, MEM_RELEASE);
        gThunkMem = nullptr;
    }

    gFoxSnprintf = nullptr;
    gOrigTarget = 0;
    gCallSite = 0;
    gGameBase = 0;
    std::memset(gOrigBytes, 0, sizeof(gOrigBytes));

    Log("[tpp::ui::hud::TelopStartTitleEvCall::SetTextMissionTelopName] Arabic episode format hook removed.\n");
}
