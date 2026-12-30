// ChapterTelop_GetFtexPathId_ArabicFix.cpp
//
// Arabic chapter telop texture fix.
//
// Why this hook point is enough:
// - ShowChapterTelop eventually calls ChapterTelopInfo::GetFtexPathId
// - ChapterTelopImpl::Update also calls ChapterTelopInfo::GetFtexPathId
// - This function is where the final per-language chapter FTEX is chosen
//
// Important:
// - This function MUST return the same pointer the original returns
// - The caller expects RAX to point to the output buffer and dereferences it
//
// Behavior:
// - For Arabic menus or Arabic subtitles, write the chapter texture id into
//   *chapterTexture and return chapterTexture
// - In other Subtitles Only modes, ask the native chapter selector for the
//   localized texture and fall back to the original when it is unavailable.

#include <windows.h>
#include <cstdint>
#include "MinHook.h"
#include "log.h"
#include "AddressSet.h"
#include "SubtitleLanguageOverride.h"

bool FoxAssetExists(uint64_t code);

// ------------------------------------------------------------
// External helpers
// ------------------------------------------------------------

// Function: current-language helper.
// Params:
// - none
using IsArabLanguage_t = bool(__cdecl*)();
static IsArabLanguage_t gIsArabLanguage = nullptr;


// ------------------------------------------------------------
// Address constants
// ------------------------------------------------------------

// Function: image base used by IDA absolute VAs.
// Params:
// - none
static constexpr uintptr_t IDA_IMAGE_BASE = 0x140000000ull;


// ------------------------------------------------------------
// Arabic chapter texture ids
// ------------------------------------------------------------

// Function: Arabic chapter textures in the exact order you provided.
// Mapping here is by chapterCode 0..3.
// Params:
// - none
static constexpr uint64_t kArabicChapterTextureIds[4] =
{
    0x156A29CFCE9E441Bull, // /Assets/tpp/ui/texture/Chapter/terop_chapter_1_ara_alp_nmp.ftex
    0x156BA1F26ECBDBD4ull, // /Assets/tpp/ui/texture/Chapter/terop_chapter_2_ara_alp_nmp.ftex
    0x156A0FFB69549AAAull, // /Assets/tpp/ui/texture/Chapter/terop_chapter_3_ara_alp_nmp.ftex
    0x15681FBE4CC91DFAull  // /Assets/tpp/ui/texture/Chapter/terop_chapter_4_ara_alp_nmp.ftex
};

// ------------------------------------------------------------
// Game function typedefs
// ------------------------------------------------------------

// Function: original ChapterTelopInfo::GetFtexPathId.
// Params:
// - param1: original RCX passthrough
// - chapterTexture: output pointer
// - chapterCode: code 0..3, game clamps 4+ back to 0
// - language: original language code
// Returns:
// - same output pointer passed in chapterTexture
using GetFtexPathId_t = uint64_t * (__fastcall*)(
    void* param1,
    uint64_t* chapterTexture,
    uint8_t   chapterCode,
    int       language
    );

static GetFtexPathId_t oGetFtexPathId = nullptr;
static void* gTargetGetFtexPathId = nullptr;

// ------------------------------------------------------------
// Function: ToRuntimeVA
// Converts an IDA absolute VA into a runtime VA using the game module.
// Params:
// - hGame: game module base
// - absVa: IDA absolute VA
// Returns:
// - runtime VA
// ------------------------------------------------------------

static __forceinline uintptr_t ToRuntimeVA(HMODULE hGame, uintptr_t absVa)
{
    return reinterpret_cast<uintptr_t>(hGame) + (absVa - IDA_IMAGE_BASE);
}

// ------------------------------------------------------------
// Function: IsArabicSafe
// Calls the game's Arabic-language helper safely.
// Params:
// - none
// Returns:
// - true if current language is Arabic
// ------------------------------------------------------------

static __forceinline bool IsArabicSafe()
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

// ------------------------------------------------------------
// Function: SafeWriteU64
// Writes a uint64_t to memory with SEH protection.
// Params:
// - dst: destination pointer
// - value: value to write
// Returns:
// - true on success
// ------------------------------------------------------------

static bool SafeWriteU64(uint64_t* dst, uint64_t value)
{
    __try
    {
        if (!dst)
            return false;

        *dst = value;
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return false;
    }
}

// ------------------------------------------------------------
// Function: GetArabicChapterTextureForCode
// Returns the Arabic chapter texture for a chapter code.
// The stock game clamps chapterCode > 3 back to 0, so we do the same.
// Params:
// - chapterCode: requested chapter code
// Returns:
// - Arabic texture path id
// ------------------------------------------------------------

static uint64_t GetArabicChapterTextureForCode(uint8_t chapterCode)
{
    if (chapterCode > 3)
        chapterCode = 0;

    return kArabicChapterTextureIds[chapterCode];
}

// ------------------------------------------------------------
// Function: hkGetFtexPathId
// The chapter card is cinematic in either Arabic mode. The original
// selection remains authoritative for unrecognized mod chapter codes.
// Params:
// - param1: original RCX passthrough
// - chapterTexture: output pointer
// - chapterCode: code 0..3
// - language: original language code
// Returns:
// - same pointer the caller passed in chapterTexture
// ------------------------------------------------------------

static uint64_t* __fastcall hkGetFtexPathId(
    void* param1,
    uint64_t* chapterTexture,
    uint8_t   chapterCode,
    int       language)
{
    if (!chapterTexture)
    {
        if (oGetFtexPathId)
            return oGetFtexPathId(param1, chapterTexture, chapterCode, language);

        return nullptr;
    }

    if (!IsArabicSafe() && (chapterCode >= _countof(kArabicChapterTextureIds) || !RL_UsesArabicSubtitleLayout()))
    {
        // The stock chapter selector accepts StrCode32(en/fr/es/pt/it/de/
        // ru/ja/cht/kor), independent of the three-letter interface codes.
        // Reuse the selected edition's own texture only for an English card.
        constexpr uint32_t codes[] = {
            0x82EA8947, 0x4F7A3E15, 0x3790F7CD, 0x5F3BC4B9, 0xCCFC3A95, 0xC1D17CB2,
            0, 0x275A3BF7, 0xE6B0C7F9, 0x0D03FA48, 0xCE7D2A71
        };
        if (!oGetFtexPathId)
            return chapterTexture;
        if (chapterCode < 4 && static_cast<uint32_t>(language) == codes[0] && RL_SelectedSubtitleFontReady())
        {
            const unsigned selected = static_cast<unsigned>(RL_SelectedSubtitleLanguage());
            if (selected > 0 && selected < _countof(codes) && codes[selected])
            {
                uint64_t localized = 0;
                const auto* result = oGetFtexPathId(param1, &localized, chapterCode, static_cast<int>(codes[selected]));
                if (result == &localized && localized && localized != UINT64_MAX &&
                    FoxAssetExists(localized) && SafeWriteU64(chapterTexture, localized))
                    return chapterTexture;
            }
        }
        return oGetFtexPathId(param1, chapterTexture, chapterCode, language);
    }

    const uint64_t arabicTexture = GetArabicChapterTextureForCode(chapterCode);
    if (!FoxAssetExists(arabicTexture))
    {
        Log("[ChapterTelopInfo::GetFtexPathId] Arabic chapter texture 0x%llX not found - vanilla texture used.\n",
            static_cast<unsigned long long>(arabicTexture));
        if (oGetFtexPathId)
            return oGetFtexPathId(param1, chapterTexture, chapterCode, language);

        return chapterTexture;
    }

    if (!SafeWriteU64(chapterTexture, arabicTexture))
    {
        if (oGetFtexPathId)
            return oGetFtexPathId(param1, chapterTexture, chapterCode, language);

        return chapterTexture;
    }

    Log("[ChapterTelopInfo::GetFtexPathId] Arabic override applied. code=%u texture=0x%llX\n",
        static_cast<unsigned>(chapterCode),
        static_cast<unsigned long long>(arabicTexture));

    return chapterTexture;
}

// ------------------------------------------------------------
// Function: InstallChapterTelopArabicFtexHook
// Resolves helpers, creates the hook, and enables it.
// Params:
// - hGame: game module base
// Returns:
// - true on success
// ------------------------------------------------------------

bool InstallChapterTelopArabicFtexHook(HMODULE hGame)
{
    if (!hGame)
        return false;

    gIsArabLanguage =
        reinterpret_cast<IsArabLanguage_t>(ToRuntimeVA(hGame, gAddr.IsArabLanguage));

    gTargetGetFtexPathId =
        reinterpret_cast<void*>(ToRuntimeVA(hGame, gAddr.GetFtexPathId));

    if (!gTargetGetFtexPathId)
    {
        Log("[ChapterTelopInfo::GetFtexPathId] Failed to resolve target.\n");
        return false;
    }

    const MH_STATUS createSt =
        MH_CreateHook(
            gTargetGetFtexPathId,
            reinterpret_cast<void*>(&hkGetFtexPathId),
            reinterpret_cast<void**>(&oGetFtexPathId));

    if (createSt != MH_OK && createSt != MH_ERROR_ALREADY_CREATED)
    {
        Log("[ChapterTelopInfo::GetFtexPathId] MH_CreateHook failed: %d\n",
            static_cast<int>(createSt));
        return false;
    }

    const MH_STATUS enableSt = MH_EnableHook(gTargetGetFtexPathId);
    if (enableSt != MH_OK && enableSt != MH_ERROR_ENABLED)
    {
        Log("[ChapterTelopInfo::GetFtexPathId] MH_EnableHook failed: %d\n",
            static_cast<int>(enableSt));
        return false;
    }

    Log("[ChapterTelopInfo::GetFtexPathId] Arabic chapter texture hook enabled.\n");
    return true;
}

// ------------------------------------------------------------
// Function: RemoveChapterTelopArabicFtexHook
// Disables and removes the hook.
// Params:
// - none
// ------------------------------------------------------------

void RemoveChapterTelopArabicFtexHook()
{
    if (gTargetGetFtexPathId)
    {
        MH_DisableHook(gTargetGetFtexPathId);
        MH_RemoveHook(gTargetGetFtexPathId);
        gTargetGetFtexPathId = nullptr;
    }

    oGetFtexPathId = nullptr;
    gIsArabLanguage = nullptr;

    Log("[ChapterTelopInfo::GetFtexPathId] Arabic chapter texture hook removed.\n");
}
