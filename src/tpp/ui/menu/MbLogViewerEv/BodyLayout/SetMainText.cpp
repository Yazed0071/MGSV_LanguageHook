#include <windows.h>
#include <cstdint>
#include <array>
#include <algorithm>
#include <iterator>
#include <cstring>
#include <mutex>
#include "MinHook.h"
#include "log.h"
#include "AddressSet.h"
#include "LanguageProfile.h"
#include "SubtitleLanguageOverride.h"
#include "SubtitleLanguagePolicy.h"
#include "DialogueLogFont.h"

using IsArabLanguage_t = bool(__cdecl*)();
using SetMainText_t = uint64_t(__fastcall*)(void* thisPtr, void* textUnit, unsigned int maxUnits, const char* text);
using GetDisplayWidth_t = float(__fastcall*)(void* node);
using GetUix_t = void*(__cdecl*)();
using SetTranslateX_t = void(__fastcall*)(void* uix, void* node, float x);

static IsArabLanguage_t gIsArabLanguage = nullptr;
static SetMainText_t oSetMainText = nullptr;
static void* gTargetSetMainText = nullptr;
static GetDisplayWidth_t gGetDisplayWidth = nullptr;
static GetUix_t gGetUix = nullptr;

static constexpr uintptr_t IDA_IMAGE_BASE = 0x140000000ull;
static constexpr uint8_t TEXT_ALIGN_RIGHT = 2;
static constexpr size_t LAYOUT_TITLE = 0x10;
static constexpr size_t LAYOUT_BODY = 0x18;
static constexpr size_t LAYOUT_ICON = 0x20;
static constexpr size_t NODE_TRANSLATION = 0x20;
static constexpr size_t NODE_SIZE = 0x40;
static constexpr size_t NODE_FLAGS = 0x90;
static constexpr size_t NODE_LINE_ALIGN = 0xD8;
static constexpr uint16_t FLAG_REBUILD = 0x10;
static constexpr size_t VT_SET_TRANSLATE_X = 0x350;
static constexpr float PIXEL_TO_TRANSLATE = 0.1f;
static constexpr size_t MAX_AUTHORED = 32;

struct AuthoredNode
{
    void* node;
    float x;
    uint8_t line;
    bool moved;
    bool dialogueAligned;
};

static AuthoredNode gAuthored[MAX_AUTHORED] = {};
static size_t gAuthoredNext = 0;
static bool gHeaderLogged = false;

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

static bool SafeReadPtr(const void* addr, void*& out)
{
    __try
    {
        out = *reinterpret_cast<void* const*>(addr);
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        out = nullptr;
        return false;
    }
}

static void* GetBodyTextNode(void* thisPtr)
{
    if (!thisPtr)
        return nullptr;

    void* node = nullptr;
    SafeReadPtr(reinterpret_cast<uint8_t*>(thisPtr) + LAYOUT_BODY, node);
    return node;
}

static bool ReadNodeX(const void* node, float& x, uint8_t& line)
{
    __try
    {
        x = *reinterpret_cast<const float*>(static_cast<const uint8_t*>(node) + NODE_TRANSLATION);
        line = static_cast<const uint8_t*>(node)[NODE_LINE_ALIGN];
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return false;
    }
}

static float ReadHalfSize(const void* node)
{
    __try
    {
        const float size = *reinterpret_cast<const float*>(static_cast<const uint8_t*>(node) + NODE_SIZE);
        if (size > 0.0f && size < 200.0f)
            return size * PIXEL_TO_TRANSLATE * 0.5f;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
    }
    return 0.0f;
}

static AuthoredNode* AuthoredFor(void* node)
{
    if (!node)
        return nullptr;
    for (AuthoredNode& entry : gAuthored)
    {
        if (entry.node == node)
            return &entry;
    }
    float x = 0.0f;
    uint8_t line = 0;
    if (!ReadNodeX(node, x, line))
        return nullptr;
    AuthoredNode& slot = gAuthored[gAuthoredNext++ % MAX_AUTHORED];
    slot = { node, x, line, false, false };
    return &slot;
}

static float DisplayWidth(void* node)
{
    if (!gGetDisplayWidth || !node)
        return -1.0f;
    __try
    {
        return gGetDisplayWidth(node);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return -1.0f;
    }
}

static void SetNodeX(void* node, float x)
{
    if (!gGetUix || !node)
        return;
    __try
    {
        void* uix = gGetUix();
        if (!uix)
            return;
        void** vt = *reinterpret_cast<void***>(uix);
        reinterpret_cast<SetTranslateX_t>(vt[VT_SET_TRANSLATE_X / sizeof(void*)])(uix, node, x);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
    }
}

static void SetLineAlign(void* node, uint8_t align)
{
    __try
    {
        uint8_t* bytes = static_cast<uint8_t*>(node);
        if (bytes[NODE_LINE_ALIGN] == align)
            return;
        bytes[NODE_LINE_ALIGN] = align;
        *reinterpret_cast<uint16_t*>(bytes + NODE_FLAGS) |= FLAG_REBUILD;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
    }
}

enum class HeaderPlacement { Original, SpeakerRight, Mirror };

static void PlaceHeader(const void* layout, HeaderPlacement placement)
{
    if (!layout)
        return;
    void* title = nullptr;
    void* body = nullptr;
    void* icon = nullptr;
    SafeReadPtr(static_cast<const uint8_t*>(layout) + LAYOUT_TITLE, title);
    SafeReadPtr(static_cast<const uint8_t*>(layout) + LAYOUT_BODY, body);
    SafeReadPtr(static_cast<const uint8_t*>(layout) + LAYOUT_ICON, icon);
    AuthoredNode* titleAuthored = AuthoredFor(title);
    AuthoredNode* iconAuthored = AuthoredFor(icon);

    // Only a fully mirrored interface moves the speech icon. Restore its authored
    // position if this row was previously used by the full Arabic interface.
    if (placement != HeaderPlacement::Mirror && iconAuthored && iconAuthored->moved)
    {
        SetNodeX(icon, iconAuthored->x);
        iconAuthored->moved = false;
    }
    if (!titleAuthored)
        return;
    if (placement == HeaderPlacement::Original)
    {
        if (titleAuthored->moved)
        {
            SetNodeX(title, titleAuthored->x);
            titleAuthored->moved = false;
        }
        if (titleAuthored->dialogueAligned)
        {
            SetLineAlign(title, titleAuthored->line);
            titleAuthored->dialogueAligned = false;
        }
        return;
    }

    SetLineAlign(title, TEXT_ALIGN_RIGHT);
    titleAuthored->dialogueAligned = true;
    float bodyX = 0.0f;
    uint8_t bodyLine = 0;
    const float bodyWidth = DisplayWidth(body);
    const float titleWidth = DisplayWidth(title);
    if (!body || !ReadNodeX(body, bodyX, bodyLine) || !(bodyWidth > 0.0f) || !(titleWidth > 0.0f))
        return;

    const float bodyRight = bodyX + bodyWidth * PIXEL_TO_TRANSLATE;
    if (placement == HeaderPlacement::SpeakerRight)
    {
        // Both boxes in UI_mb_log_list_body are left-anchored siblings. Recompute
        // the absolute X from their widths, never a delta from the last row.
        SetNodeX(title, bodyRight - titleWidth * PIXEL_TO_TRANSLATE);
        titleAuthored->moved = true;
        return;
    }
    if (!iconAuthored)
        return;
    const float mirror = bodyX + bodyRight;
    float iconX = mirror - iconAuthored->x;
    float titleX = mirror - titleAuthored->x - titleWidth * PIXEL_TO_TRANSLATE;
    const float overhang = iconX + ReadHalfSize(icon) - bodyRight;
    if (overhang > 0.0f)
    {
        iconX -= overhang;
        titleX -= overhang;
    }
    SetNodeX(icon, iconX);
    SetNodeX(title, titleX);
    titleAuthored->moved = true;
    iconAuthored->moved = true;

    if (!gHeaderLogged)
    {
        gHeaderLogged = true;
        Log("[MbLogViewerEv::BodyLayout] Arabic speaker header mirrored across the body box (x %.2f, width %.1f): "
            "icon %.2f -> %.2f, name %.2f -> %.2f (box %.1f), name right-aligned\n",
            bodyX, bodyWidth, iconAuthored->x, iconX, titleAuthored->x, titleX, titleWidth);
    }
}

static void ApplyDialogueAlignment(void* node, bool arabic)
{
    if (!node)
        return;
    if (arabic)
    {
        if (auto* authored = AuthoredFor(node))
        {
            SetLineAlign(node, TEXT_ALIGN_RIGHT);
            authored->dialogueAligned = true;
        }
    }
    else
    {
        for (auto& entry : gAuthored)
        {
            if (entry.node != node || !entry.dialogueAligned)
                continue;
            SetLineAlign(node, entry.line);
            entry.dialogueAligned = false;
            break;
        }
    }
}

namespace
{
    struct SpeakerLabel
    {
        int id;
        const char* english;
        const char* arabic;
    };

    constexpr SpeakerLabel kSpeakerLabels[] = {
#include "DialogueSpeakerText.inc"
    };

    template<typename T> const T& At(const void* data, size_t offset)
    {
        return *reinterpret_cast<const T*>(static_cast<const uint8_t*>(data) + offset);
    }

    bool ContainsArabic(const char* text)
    {
        if (!text)
            return false;
        const auto* p = reinterpret_cast<const unsigned char*>(text);
        for (; *p; ++p)
        {
            if (*p >= 0xd8 && *p <= 0xdb && (p[1] & 0xc0) == 0x80)
                return true;
            if (*p == 0xef && p[1] &&
                ((p[1] == 0xad && p[2] >= 0x90 && p[2] <= 0xbf) ||
                 (p[1] >= 0xae && p[1] <= 0xb7 && (p[2] & 0xc0) == 0x80) ||
                 (p[1] == 0xb9 && p[2] >= 0xb0 && p[2] <= 0xbf) ||
                 (p[1] >= 0xba && p[1] <= 0xbb && (p[2] & 0xc0) == 0x80)))
                return true;
        }
        return false;
    }

    struct SelectedSpeaker
    {
        int id;
        const char* names[SubtitleLanguagePolicy::kLanguageCount];
    };

    constexpr SelectedSpeaker kSelectedSpeakers[] = {
#include "DialogueSelectedSpeakers.inc"
    };
    static_assert(std::size(kSelectedSpeakers) == std::size(kSpeakerLabels));

    constexpr int kArabicLanguage = SubtitleLanguagePolicy::kArabic;

    int ActiveSubtitleLanguage()
    {
        return RL_SelectedSubtitleFontReady() ? RL_SelectedSubtitleLanguage() : -1;
    }

    const char* MatchSpeaker(int id, const char* stock, int language = kArabicLanguage)
    {
        const auto begin = std::begin(kSpeakerLabels);
        const auto end = std::end(kSpeakerLabels);
        const auto found = std::lower_bound(begin, end, id,
            [](const SpeakerLabel& label, int value) { return label.id < value; });
        // Keep game-specific redaction and any replacement labels in control.
        if (found == end || found->id != id || !stock || std::strcmp(stock, found->english) != 0)
            return nullptr;
        if (language == kArabicLanguage)
            return ContainsArabic(found->arabic) ? found->arabic : nullptr;
        const auto& selected = kSelectedSpeakers[found - begin];
        if (selected.id != id || language <= 0 || size_t(language) >= std::size(selected.names))
            return nullptr;
        return selected.names[language];
    }

    struct CaptureFrame;
    thread_local CaptureFrame* activeCapture = nullptr;
    struct CaptureFrame
    {
        CaptureFrame* previous = activeCapture;
        int language = ActiveSubtitleLanguage();
        const char* speaker = nullptr;
        CaptureFrame() { activeCapture = language > 0 ? this : nullptr; }
        ~CaptureFrame() { activeCapture = previous; }
    };

    struct LogFrame;
    thread_local LogFrame* activeLog = nullptr;
    struct LogFrame
    {
        LogFrame* previous = activeLog;
        void* viewer;
        int language = ActiveSubtitleLanguage();
        void* title = nullptr;
        void* body = nullptr;
        DialogueLog::Font titleFont = DialogueLog::Font::Original;
        DialogueLog::Font bodyFont = DialogueLog::Font::Original;
        explicit LogFrame(void* object) : viewer(object) { activeLog = this; }
        ~LogFrame() { activeLog = previous; }
    };

    constexpr uint32_t kRecordCount = 100;
    constexpr size_t kRecordSize = 0x20;
    constexpr size_t kRecordCountOffset = 0xc80;
    constexpr size_t kRecordCursor = 0xc84;
    constexpr size_t kRecordText = 0x08;
    constexpr size_t kRecordTitle = 0x10;
    constexpr size_t kRecordTime = 0x18;

    struct CaptionRecord
    {
        uint64_t text = 0;
        const char* stock = nullptr;
        uint64_t time = 0;
        const char* speaker = nullptr;
        int language = -1;
    };

    std::mutex recordsLock;
    void* currentCollector = nullptr;
    std::array<CaptionRecord, kRecordCount> captionRecords{};

    using CaptureLog = void(__fastcall*)(void*);
    using Speaker = const char*(__fastcall*)(int);
    using AddLog = uint64_t(__fastcall*)(void*, int, const char*, const char*);
    using UpdateDisplay = void(__fastcall*)(void*, char, unsigned);
    using GetText = const char*(__fastcall*)(void*, unsigned);
    using GetRecord = const uint8_t*(__fastcall*)(void*, unsigned);

    CaptureLog originalCapture = nullptr;
    Speaker originalSpeaker = nullptr;
    AddLog originalAdd = nullptr;
    UpdateDisplay originalUpdate = nullptr;
    GetText originalTitle = nullptr;
    GetText getBody = nullptr;
    GetRecord getRecord = nullptr;
    std::array<void*, 5> logHooks{};

    void __fastcall Capture(void* subtitles)
    {
        CaptureFrame capture;
        originalCapture(subtitles);
    }

    const char* __fastcall SpeakerName(int id)
    {
        const char* stock = originalSpeaker(id);
        if (activeCapture)
            activeCapture->speaker = MatchSpeaker(id, stock, activeCapture->language);
        return stock;
    }

    uint64_t __fastcall Store(void* collector, int type, const char* text, const char* stock)
    {
        const auto index = (At<uint32_t>(collector, kRecordCountOffset) +
                            At<uint32_t>(collector, kRecordCursor)) % kRecordCount;
        const uint64_t result = originalAdd(collector, type, text, stock);
        std::lock_guard<std::mutex> guard(recordsLock);
        if (currentCollector != collector)
        {
            currentCollector = collector;
            captionRecords.fill({});
        }
        auto& entry = captionRecords[index];
        const auto* record = static_cast<const uint8_t*>(collector) + index * kRecordSize;
        entry = {};
        if (activeCapture && type >= 1 && type <= 3)
            entry = {At<uint64_t>(record, kRecordText), stock, At<uint64_t>(record, kRecordTime),
                     activeCapture->speaker, activeCapture->language};
        return result;
    }

    CaptionRecord StoredCaption(void* collector, const uint8_t* entry)
    {
        if (!entry || !collector)
            return {};
        const auto offset = reinterpret_cast<uintptr_t>(entry) - reinterpret_cast<uintptr_t>(collector);
        if (offset % kRecordSize || offset / kRecordSize >= kRecordCount)
            return {};
        std::lock_guard<std::mutex> guard(recordsLock);
        const auto& marker = captionRecords[offset / kRecordSize];
        if (currentCollector != collector || marker.stock != At<const char*>(entry, kRecordTitle) ||
            marker.text != At<uint64_t>(entry, kRecordText) || marker.time != At<uint64_t>(entry, kRecordTime))
            return {};
        return marker;
    }

    void __fastcall Update(void* viewer, char rebuild, unsigned depth)
    {
        LogFrame frame(viewer);
        originalUpdate(viewer, rebuild, depth);
    }

    const uint8_t* DialogueRecord(void* viewer, unsigned index, void*& collector)
    {
        if (index >= 128 || At<uint8_t>(viewer, 0x81c0 + 8 * index) != 0)
            return nullptr;
        collector = At<void*>(viewer, 0x85f8);
        const auto recordIndex = At<uint32_t>(viewer, 0x81c4 + 8 * index);
        if (!collector || recordIndex >= kRecordCount || recordIndex >= At<uint32_t>(collector, kRecordCountOffset))
            return nullptr;
        const auto* record = getRecord(collector, recordIndex);
        if (!record)
            return nullptr;
        const int type = At<int>(record, 0);
        return type >= 1 && type <= 3 ? record : nullptr;
    }

    bool SelectedCaption(const LogFrame& frame, unsigned index, CaptionRecord& marker)
    {
        if (frame.language <= 0)
            return false;
        // The external provider and older, untagged records can still supply
        // identifiable Arabic text. Never retag a different captured language.
        if (At<uint8_t>(frame.viewer, 0x85e3) == 6)
            return frame.language == kArabicLanguage;
        void* collector = nullptr;
        const auto* record = DialogueRecord(frame.viewer, index, collector);
        if (!record)
            return false;
        marker = StoredCaption(collector, record);
        return marker.language == frame.language ||
            (marker.language < 0 && frame.language == kArabicLanguage);
    }

    const char* __fastcall Title(void* viewer, unsigned index)
    {
        const char* title = originalTitle(viewer, index);
        if (!activeLog || activeLog->viewer != viewer)
            return title;

        auto& frame = *activeLog;
        frame.title = frame.body = nullptr;
        frame.titleFont = frame.bodyFont = DialogueLog::Font::Original;
        const auto row = index - At<uint32_t>(viewer, 0x168);
        if (row >= 7)
            return title;

        const auto* layout = static_cast<const uint8_t*>(viewer) + 0x8680 + 0x50 * row;
        frame.title = At<void*>(layout, LAYOUT_TITLE);
        frame.body = At<void*>(layout, LAYOUT_BODY);
        CaptionRecord marker;
        if (SelectedCaption(frame, index, marker))
        {
            if (marker.stock == title && marker.speaker)
            {
                title = marker.speaker;
                frame.titleFont = frame.language == kArabicLanguage ?
                    DialogueLog::Font::Arabic : DialogueLog::Font::Selected;
            }
            else if (frame.language == kArabicLanguage && ContainsArabic(title))
                frame.titleFont = DialogueLog::Font::Arabic;
        }
        // The native viewer stores the title before SetMainText. Do not touch the
        // title from the independent body-only premeasure used on reverse scroll.
        if (!IsArabicSafe())
            PlaceHeader(layout, frame.titleFont == DialogueLog::Font::Arabic ?
                HeaderPlacement::SpeakerRight : HeaderPlacement::Original);
        return title;
    }

    void RemoveDialogueLog()
    {
        for (auto*& target : logHooks)
        {
            if (!target)
                continue;
            MH_DisableHook(target);
            MH_RemoveHook(target);
            target = nullptr;
        }
    }

    template<size_t N>
    bool SameCode(void* target, const std::array<uint8_t,N>& bytes)
    {
        return std::memcmp(target, bytes.data(), N) == 0;
    }

    bool InstallDialogueLog(HMODULE hGame)
    {
        if (gGameBuild == GameBuild::Unknown)
            return false;
        const bool jp = gGameBuild == GameBuild::Japanese;
        const auto resolve = [&](uintptr_t en, uintptr_t shift) {
            return reinterpret_cast<void*>(ToRuntimeVA(hGame, en - (jp ? shift : 0)));
        };
        auto* capture = resolve(0x1409292C0, 0x100);
        auto* speaker = resolve(0x140913FF0, 0x120);
        auto* store = resolve(0x140928FD0, 0x100);
        auto* update = resolve(0x14087C400, 0xB0);
        auto* title = resolve(0x14087B240, 0xB0);
        auto* body = resolve(0x14087B1B0, 0xB0);
        auto* record = resolve(0x140929260, 0x100);
        if (!SameCode(capture, std::array<uint8_t,10>{0x48,0x85,0xC9,0x0F,0x84,0xF8,0,0,0,0x56}) ||
            !SameCode(speaker, std::array<uint8_t,9>{0x40,0x53,0x48,0x83,0xEC,0x70,0x48,0x8B,0x05}) ||
            !SameCode(store, std::array<uint8_t,10>{0x48,0x89,0x5C,0x24,8,0x48,0x89,0x6C,0x24,0x10}) ||
            !SameCode(update, std::array<uint8_t,10>{0x41,0x83,0xF8,4,0x0F,0x83,0x11,5,0,0}) ||
            !SameCode(title, std::array<uint8_t,11>{0x48,0x83,0xEC,0x28,0x80,0xB9,0xE3,0x85,0,0,6}) ||
            !SameCode(body, std::array<uint8_t,14>{0x48,0x83,0xEC,0x28,0x80,0xB9,0xE3,0x85,0,0,6,0x4C,0x8B,0xC1}) ||
            !SameCode(record, std::array<uint8_t,7>{0x44,0x8B,0x81,0x84,0x0C,0,0}))
            return false;

        getBody = reinterpret_cast<GetText>(body);
        getRecord = reinterpret_cast<GetRecord>(record);
        struct Hook { void* at; void* detour; void** next; };
        const Hook hooks[]{
            {capture, reinterpret_cast<void*>(&Capture), reinterpret_cast<void**>(&originalCapture)},
            {speaker, reinterpret_cast<void*>(&SpeakerName), reinterpret_cast<void**>(&originalSpeaker)},
            {store, reinterpret_cast<void*>(&Store), reinterpret_cast<void**>(&originalAdd)},
            {update, reinterpret_cast<void*>(&Update), reinterpret_cast<void**>(&originalUpdate)},
            {title, reinterpret_cast<void*>(&Title), reinterpret_cast<void**>(&originalTitle)},
        };
        for (size_t i = 0; i < logHooks.size(); ++i)
        {
            const auto& h = hooks[i];
            if (MH_CreateHook(h.at, h.detour, h.next) != MH_OK)
            {
                RemoveDialogueLog();
                return false;
            }
            logHooks[i] = h.at;
            if (MH_EnableHook(h.at) != MH_OK)
            {
                RemoveDialogueLog();
                return false;
            }
        }
        Log("[ArabicDialogueLog] native subtitle transcript and speaker hooks installed.\n");
        return true;
    }
}

DialogueLog::Font DialogueLog::FontForNode(const void* node)
{
    if (activeLog && node)
    {
        if (node == activeLog->title)
            return activeLog->titleFont;
        if (node == activeLog->body)
            return activeLog->bodyFont;
    }
    return Font::Unrelated;
}

static uint64_t __fastcall hkSetMainText(void* thisPtr, void* textUnit, unsigned int maxUnits, const char* text)
{
    if (!oSetMainText)
        return 0;

    const bool mirrored = IsArabicSafe();
    void* node = GetBodyTextNode(thisPtr);
    bool arabicBody = mirrored;
    if (activeLog)
    {
        auto& frame = *activeLog;
        const auto first = reinterpret_cast<uintptr_t>(frame.viewer) + 0x8680;
        const auto offset = reinterpret_cast<uintptr_t>(thisPtr) - first;
        if (offset < 7 * 0x50 && offset % 0x50 == 0)
        {
            frame.body = node;
            frame.bodyFont = DialogueLog::Font::Original;
            const auto index = At<uint32_t>(frame.viewer, 0x168) + unsigned(offset / 0x50);
            CaptionRecord marker;
            if (SelectedCaption(frame, index, marker))
            {
                if (frame.language != kArabicLanguage)
                    frame.bodyFont = DialogueLog::Font::Selected;
                else if (ContainsArabic(text))
                    frame.bodyFont = DialogueLog::Font::Arabic;
            }
            arabicBody |= frame.bodyFont == DialogueLog::Font::Arabic;
        }
    }

    ApplyDialogueAlignment(node, arabicBody);
    const uint64_t result = oSetMainText(thisPtr, textUnit, maxUnits, text);
    if (arabicBody)
        ApplyDialogueAlignment(GetBodyTextNode(thisPtr), true);
    if (mirrored)
        PlaceHeader(thisPtr, HeaderPlacement::Mirror);
    else if (!activeLog)
        PlaceHeader(thisPtr, HeaderPlacement::Original);
    return result;
}

bool InstallMbLogViewerBodyLayoutSetMainTextArabicHook(HMODULE hGame)
{
    if (!hGame)
        return false;

    gIsArabLanguage = &RL_IsRightToLeft;

    gTargetSetMainText =
        reinterpret_cast<void*>(ToRuntimeVA(hGame, gAddr.SetMainText));
    if (gAddr.ModelNodeText_GetDisplayWidth)
        gGetDisplayWidth =
            reinterpret_cast<GetDisplayWidth_t>(ToRuntimeVA(hGame, gAddr.ModelNodeText_GetDisplayWidth));
    if (gAddr.GetUixUtilityToFeedQuarkEnvironment)
        gGetUix = reinterpret_cast<GetUix_t>(ToRuntimeVA(hGame, gAddr.GetUixUtilityToFeedQuarkEnvironment));

    if (!gTargetSetMainText)
    {
        Log("[MbLogViewerEv::BodyLayout::SetMainText] Failed to resolve target.\n");
        return false;
    }

    const MH_STATUS createSt =
        MH_CreateHook(
            gTargetSetMainText,
            reinterpret_cast<void*>(&hkSetMainText),
            reinterpret_cast<void**>(&oSetMainText));

    if (createSt != MH_OK && createSt != MH_ERROR_ALREADY_CREATED)
    {
        Log("[MbLogViewerEv::BodyLayout::SetMainText] MH_CreateHook failed: %d\n", static_cast<int>(createSt));
        return false;
    }

    const MH_STATUS enableSt = MH_EnableHook(gTargetSetMainText);
    if (enableSt != MH_OK && enableSt != MH_ERROR_ENABLED)
    {
        Log("[MbLogViewerEv::BodyLayout::SetMainText] MH_EnableHook failed: %d\n", static_cast<int>(enableSt));
        return false;
    }

    Log("[MbLogViewerEv::BodyLayout::SetMainText] Hook enabled.\n");
    if (!InstallDialogueLog(hGame))
        Log("[ArabicDialogueLog] native dialogue log routing unavailable.\n");
    return true;
}

void RemoveMbLogViewerBodyLayoutSetMainTextArabicHook()
{
    RemoveDialogueLog();
    if (gTargetSetMainText)
    {
        MH_DisableHook(gTargetSetMainText);
        MH_RemoveHook(gTargetSetMainText);
        gTargetSetMainText = nullptr;
    }

    oSetMainText = nullptr;
    gIsArabLanguage = nullptr;
    gGetDisplayWidth = nullptr;
    gGetUix = nullptr;
    gAuthoredNext = 0;
    for (AuthoredNode& entry : gAuthored)
        entry = {};
    gHeaderLogged = false;
}