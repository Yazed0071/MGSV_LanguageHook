#include "pch.h"
#include "SubtitleLanguageOverride.h"
#include "SubtitleLanguagePolicy.h"
#include "MissionIntroFont.h"
#include "DialogueLogFont.h"

#include <atomic>
#include <cstddef>
#include <mutex>
#include <unordered_map>
#include <cstring>
#include <cwchar>
#include <iterator>
#include <new>
#include "AddressSet.h"
#include "LanguageProfile.h"
#include "MinHook.h"
#include "log.h"

bool FoxAssetLookupReady();
bool RL_HasArabicSubtitleSingleTextScope();
bool RL_HasArabicSubtitleLayoutScope();
bool FoxAssetExists(uint64_t code);
bool FoxPackExists(uint64_t code, bool withTextures);

namespace
{
    using namespace SubtitleLanguagePolicy;
    constexpr uintptr_t kImageBase = 0x140000000ull;
    constexpr size_t kLanguagePhase = 0x84; // UiDepend::ReloadForLangChange
    constexpr size_t kNodeFontId = 0x94;
    constexpr size_t kNodeFontName = 0x9c;
    constexpr size_t kNodeFontMetricsOverride = 0xa0;
    constexpr size_t kNodeFontGroup = 0xa8;
    constexpr size_t kNodeRubyFontGroup = 0xb0;
    constexpr size_t kFontAtlas = 0x28;
    constexpr size_t kFontCacheId = 0x42;
    constexpr unsigned kCacheFontShift = 28;
    constexpr uint32_t kCacheFontMask = 0xFu << kCacheFontShift;
    constexpr uint32_t kCaptionFontGroup = 0xA56FF52Eu; // sbt-sys-M in the vanilla subtitle UIF
    constexpr wchar_t kArabicSection[] = L"Arabic";
    constexpr wchar_t kLanguageSection[] = L"SubtitleTranslationMode";
    constexpr wchar_t kModeKey[] = L"SubtitlesOnly";

    using ApplyLanguage = void(__fastcall*)(int);
    using ReloadLanguage = bool(__fastcall*)(void*, void*, int);
    using SetSubtitleLanguage = int*(__fastcall*)(void*, int*, uint64_t);
    using SetupFontGroup = void(__fastcall*)(void*, void*);
    using LoadFontSlot = bool(__fastcall*)(uint32_t, const char*, const char*);
    using UnloadFontSlot = void(__fastcall*)(uint32_t);
    using GetNativeInstance = void*(__fastcall*)();
    using GetUiLanguage = int(__fastcall*)(void*);
    using ReloadSubtitlePackages = void(__fastcall*)(void*);

    struct Addresses
    {
        uintptr_t apply;
        uintptr_t reload;
        uintptr_t textSetter;
        uintptr_t fontSetup;
        uintptr_t fontLoad;
        uintptr_t fontUnload;
        uintptr_t quarkTable;
        uintptr_t subtitleManager;
        uintptr_t reloadSubtitleBlocks;
        uintptr_t reloadSubtitleOptions;
    };

    // Both Japanese 1.0.15.4 executables have the same addresses for these functions.
    constexpr Addresses kEnglishAddresses{0x14090FA70ull, 0x14092ED80ull, 0x1404D3D70ull,
                                           0x141DB70B0ull, 0x141C32A60ull, 0x141C32AA0ull,
                                           0x140BFF050ull, 0x1404D2450ull, 0x1404D3220ull, 0x1404D3450ull};
    constexpr Addresses kJapaneseAddresses{0x14090F950ull, 0x14092EC80ull, 0x1404D4190ull,
                                            0x141DB7120ull, 0x141C32710ull, 0x141C32750ull,
                                            0x140BFEFD0ull, 0x1404D2860ull, 0x1404D3640ull, 0x1404D3870ull};
    constexpr uint8_t kApplyCode[]{0x89, 0x4C, 0x24, 0x08, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54};
    constexpr uint8_t kReloadCode[]{0x48, 0x89, 0x5C, 0x24, 0x10, 0x55, 0x56, 0x57, 0x48, 0x83, 0xEC, 0x60};
    constexpr uint8_t kTextSetterCode[]{0x48, 0x89, 0x5C, 0x24, 0x08, 0x49, 0xBB, 0xFF, 0xFF, 0xFF};
    constexpr uint8_t kFontSetupCode[]{0x0F, 0xB7, 0x81, 0x90, 0x00, 0x00, 0x00, 0x4C, 0x8B, 0xC1};
    constexpr uint8_t kFontLoadCode[]{0x48, 0x83, 0xEC, 0x38, 0x8B, 0xC1, 0x48, 0x8B, 0x0D};
    constexpr uint8_t kEnglishUnloadCode[]{0x8B,0xD1,0x48,0x8B,0x0D,0x0F,0x11,0xF6,0x00};
    constexpr uint8_t kJapaneseUnloadCode[]{0x8B,0xD1,0x48,0x8B,0x0D,0x5F,0x14,0xF6,0x00};
    constexpr uintptr_t kNativeSubtitleLanguageIds = 0x142A0F2F0ull;
    // The first of the three stock aliases accepted by SetSubtitleLanguage.
    constexpr uint64_t kNativeBankAliases[]{
        0xEE84D9E366D5, 0x568548523B83, 0xB8291DFF16EB, 0x49BD3527D46B, 0x98D3ECDF4D28, 0x096236CB3B69,
        0x52CF1BB025C6, 0x923734DEB896, 0xBF0C05541021, 0xBCF4163761B0, 0x7EEB8700C30A,
    };

    // SubtitleManager orders its bank indices independently from GameConfig.
    constexpr unsigned kMenuToSubtitleBank[]{1, 2, 5, 6, 3, 4, 8, 7, 0, 9, 10};

    constexpr uint64_t SubtitleBankAlias(int language)
    {
        return kNativeBankAliases[kMenuToSubtitleBank[language]];
    }

    struct Profile
    {
        const char* uiCode;
        const wchar_t* preference;
        int slot;
        const char* font;
        uint64_t fontCode;
        uint64_t primaryBlock;
        uint64_t alternateBlock;
    };

    // Stock TPP stores its normal subtitle packs under EngVoice. The
    // separately installed Asian packs have an additional JpnVoice tree.
    constexpr Profile kProfiles[]{
        {"eng", L"eng", -1, nullptr, 0, 0},
        {"fre", L"fre", -1, nullptr, 0, 0x522B36AEA492B5A4, 0x522B7AC6DCCEFD60},
        {"spa", L"spa", -1, nullptr, 0, 0x522B70297C862190, 0x522917F783948EB1},
        {"por", L"por", -1, nullptr, 0, 0x52285BAE2C61DD45, 0x522AAD3958118CD8},
        {"ita", L"ita", -1, nullptr, 0, 0x522BAF2871C922EA, 0x522BD0BED81258B6},
        {"ger", L"ger", -1, nullptr, 0, 0x5228BCE9FD3150D4, 0x52285F8CD2EAA298},
        {"ara", kModeKey, kFontSlot, "/Assets/tpp/font/arabia.ffnt", 0x366017E7C1F783B6, 0},
        {"rus", L"rus", 5, "/Assets/tpp/font/font_def_rus.ffnt", 0x3662D3E4F7B5E377, 0x5229E1471E1F4A5C, 0x522A18DE6C7C7F33},
        {"jpn", L"jpn", 6, "/Assets/tpp/font/font_def_jp.ffnt", 0x36631EAA10ACE47A, 0x522B9224FE9EC03D, 0x5228E93C48D185C0},
        {"cht", L"cht", 7, "/Assets/tpp/font/font_def_chn.ffnt", 0x366218A916470CEF, 0},
        {"kor", L"kor", 7, "/Assets/tpp/font/font_def_hgl.ffnt", 0x36619021A200B6C1, 0},
    };
    static_assert(std::size(kProfiles) == kLanguageCount && std::size(kNativeBankAliases) == kLanguageCount &&
                  std::size(kMenuToSubtitleBank) == kLanguageCount);

    constexpr uint8_t kQuarkTableCode[]{0x48,0x83,0xEC,0x28,0xE8,0x47,0xFF,0xFF,0xFF,0x48,0x8B,0x40,0x08};
    constexpr uint8_t kGetEnglishManagerCode[]{0x48,0x8B,0x05,0xD9,0xA7,0x6D,0x02,0xC3};
    constexpr uint8_t kGetJapaneseManagerCode[]{0x48,0x8B,0x05,0xC9,0xA3,0x6D,0x02,0xC3};
    constexpr uint8_t kReloadSubtitleCode[]{0x40,0x55,0x53,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57};
    constexpr uint8_t kReadActiveUiCode[]{0x48,0x8B,0x88,0x98,0x00,0x00,0x00,0x48,0x8B,0x41,0x40,
                                          0x48,0x8B,0x48,0x50,0x48,0x8B,0x01,0xFF,0x90,0x68,0x02,0x00,0x00};

    // QAR paths of all 48 translated subtitle blocks for each voice. Both
    // supported Arabic Addon font editions mount this same pair of inventories.
    constexpr uint64_t kArabicSubtitlePacks[] = {
        0x522BE370BE8F2CC4ull, 0x522AF6BA9022E07Cull, 0x52293708E2234A78ull, 0x522A84121552464Cull,
        0x522A8914DEDE44A6ull, 0x522937C7FB7A1F7Bull, 0x52281523462922A5ull, 0x522A3D8EB7368D3Aull,
        0x52282A9FD1152DBAull, 0x52284BD8AADC3AE4ull, 0x522B8F0F5273C2A2ull, 0x5229ADFCBCE22CA1ull,
        0x52296A856F832609ull, 0x522B32774BDE4542ull, 0x522B3E66CFD2DBFEull, 0x522B7A96A4DB7F0Dull,
        0x522A551F9B49F6FBull, 0x522A3B963F3ADE92ull, 0x522AC9874B504C43ull, 0x5228A072DA1E7377ull,
        0x5229657721158248ull, 0x522ACC7CDED746A5ull, 0x5228C84551C3A693ull, 0x52282E60D5A0B515ull,
        0x522B66C6670A9BC7ull, 0x52292FC539047854ull, 0x522BB6EEF75E9C3Full, 0x522BA464B64BD84Eull,
        0x522831C2A4973788ull, 0x522A8A0C6184DF5Full, 0x522970A0119F6343ull, 0x5229DF77C540F075ull,
        0x522BA1E917E60FB7ull, 0x522B4776F2A6A0E0ull, 0x5229BDCD9828373Cull, 0x5229920140507AACull,
        0x522B6780D1777C23ull, 0x522B27BB9160933Bull, 0x522916BD7D31D13Full, 0x522895F95726B3B7ull,
        0x5228F4FD839AEB51ull, 0x5228FC4896CB5408ull, 0x52288631A9F02CAAull, 0x52296F02CE58BD06ull,
        0x522BBC06E1D6F12Cull, 0x5229AE5373FCEE10ull, 0x522A7BA3FEC0B55Dull, 0x522A8B6666773DAFull,
        0x522BD428BBCA4F81ull, 0x52291B439ECD3325ull, 0x52282294FB5F9C37ull, 0x522A1B77B1833B04ull,
        0x522ACE48E477044Full, 0x522A39468CA161C7ull, 0x522A800524083ABCull, 0x52285116BFE882BEull,
        0x522A3CB16832DA25ull, 0x522B231FEA55F60Bull, 0x522AAC687D59AC02ull, 0x522961AC7B0C9229ull,
        0x52291F7CF0102D60ull, 0x5228E6BB64D89563ull, 0x522BFB5329101D3Full, 0x5228995E0187B796ull,
        0x522BC2B9A32B1CCBull, 0x522BCFC9CAA7DD06ull, 0x5228B37722C66939ull, 0x522ABE50C3B95CB8ull,
        0x52288B429F1664EAull, 0x52291EC4275DB14Dull, 0x52291074FBBA5B11ull, 0x522BE7317983F357ull,
        0x5229E7A22FA6D006ull, 0x5229AD6D4F2044BEull, 0x522A4B4F45E34319ull, 0x522855458D9C173Cull,
        0x522996036AA4B841ull, 0x5229D3544C7BC7C2ull, 0x52287EDC22DECF89ull, 0x5229813A281C4EDFull,
        0x52296D89599EB797ull, 0x522B0240B98A7984ull, 0x522B567F0B1CD13Dull, 0x522934B5FC7C475Full,
        0x522AE4CA921A0B48ull, 0x522A765A24D28FC4ull, 0x522BA14E017EC516ull, 0x522B68639E671089ull,
        0x522B2C2681298E05ull, 0x5228CE532F485BF3ull, 0x5228DA9033CD1D94ull, 0x5228119B60B0762Cull,
        0x522A318C1179EE7Cull, 0x5228B9ABEACC64F5ull, 0x522B866782C4F433ull, 0x5229E1692FBE75B8ull,
    };

    // Mounted subtitle inventories supplied by the optional official add-ons.
    constexpr uint64_t kChineseSubtitlePacks[] = {
        0x522BF589ADE3C67Full, 0x522BC910D628166Full, 0x522BD86531534AC7ull, 0x522B3722A3862D4Dull,
        0x522A484784DC0369ull, 0x5229E7F560C91FA2ull, 0x5229538A59B413FDull, 0x5229C88F582CEE4Eull,
        0x5229701618EEEC15ull, 0x522ADE9C480BBD8Bull, 0x522BC1A7B6F01A73ull, 0x522AAD84BBB85066ull,
        0x522938F9D08CA474ull, 0x5229C875633CB6E1ull, 0x522B132F19C1E18Aull, 0x52283EF07421B920ull,
        0x522A3A17C39D77FCull, 0x5228C39DCB68711Aull, 0x522AABF50D9CDF35ull, 0x52291FF2AC69565Cull,
        0x522B4AE3031A7014ull, 0x5229C519AF83318Cull, 0x52280F61D4F2AA94ull, 0x522BE7071F1A5C8Dull,
        0x52289AF00A9A476Full, 0x5229CBC67101B3ABull, 0x522845AE6878F3A2ull, 0x5229BFBBE93B28EBull,
        0x5229E31EA9A70F0Cull, 0x522A33E7DBCC7F2Cull, 0x5229DE9C9EF62F29ull, 0x522A51BE5478C2BFull,
        0x5229472CFEAB2750ull, 0x5228F47BF04E26B6ull, 0x5228E9AF3F8B7EDFull, 0x5228B3B6838097A3ull,
        0x5228AA3DB8E58DBBull, 0x522B97347C1E76D9ull, 0x522BAAAB1D5666C1ull, 0x522AB2F2DCF365F0ull,
        0x52295288511ACF87ull, 0x522B73E3B1A43849ull, 0x522AC18A7A1BF655ull, 0x5229FAB63C1E349Aull,
        0x5229E130D8688E72ull, 0x522B57DDEA79AB58ull, 0x522A39CB0147396Aull, 0x522AECC5C8EA0D58ull,
        0x522AFD4F4D9901B1ull, 0x522A9D3475813799ull, 0x5228C4FE53287E51ull, 0x5228A5FC17D00D8Dull,
        0x5228B76E84876A46ull, 0x5229AB09ABD44511ull, 0x5229B4423783B821ull, 0x522B0BDD2E69C8A3ull,
        0x522B4CF5DCB72CCEull, 0x522ACEC012E3D4B7ull, 0x52280244344BCF70ull, 0x5228A593C44C0B21ull,
        0x52291818682DC4FFull, 0x5228A53070B841CDull, 0x522A454915660A11ull, 0x52297582F4659E89ull,
        0x522B43CAA41F074Aull, 0x522AB07C0437A238ull, 0x522ABB8B7F7924CCull, 0x5229F3AF78D1FE47ull,
        0x522BDCFFDC2F7B3Dull, 0x522844AFB7621AECull, 0x52290D56F19F4D64ull, 0x5228857E0FF1B4D6ull,
        0x52288450B8BB7175ull, 0x522851EE2F33EAE1ull, 0x5229680C95A9806Eull, 0x522882E97CD74EBDull,
        0x522B5029F45C3976ull, 0x522A30695115CBE2ull, 0x522AC3D009FC341Full, 0x522A8CB5E33A68FFull,
        0x522941DCDEF06C4Dull, 0x5228AD927E72DD23ull, 0x5229812DECAB2565ull, 0x522ABDD2A1AC5047ull,
        0x522812DE9F16BF27ull, 0x522A4E586D9126C9ull, 0x5228233D8926601Aull, 0x5228C80243C57A72ull,
        0x5228516382E0675Eull, 0x5229C17B390C9F03ull, 0x522AA4E74240A24Aull, 0x522816E3DD25F440ull,
        0x522B137AAF72BA2Cull, 0x522B20E5D4C721BFull,
    };

    constexpr uint64_t kKoreanSubtitlePacks[] = {
        0x522AFA5609800450ull, 0x522A4D1CFF843BD8ull, 0x5229EFFDF246CD65ull, 0x522B1EC0DA1781D1ull,
        0x5229C2C75C160226ull, 0x522B51BA2D7460B9ull, 0x522A324A8948301Dull, 0x5228F3D371ADC67Bull,
        0x52296D1C58C2033Full, 0x522B7E1F579FA1C5ull, 0x52292B9442407015ull, 0x522A1D510F99FFD2ull,
        0x522AADA7DA02F1F1ull, 0x5229EC34A2F0BE13ull, 0x5228218B05B9E684ull, 0x5228D134DA5D4DBBull,
        0x522B4B16BBB597D3ull, 0x522B815FDAA0780Dull, 0x522A733D1F7D4272ull, 0x522B5D358B166116ull,
        0x52287D00F7D2A274ull, 0x522A0A01AA38B094ull, 0x5228280F753B76D9ull, 0x522946B0672704D1ull,
        0x5228D88AB557FC74ull, 0x5229117A040F478Cull, 0x52299BFF9F90CCABull, 0x5228E2F01A0429C9ull,
        0x522ABF1F49719E63ull, 0x522BCC1C2B0F4B03ull, 0x5228C2B82B20D8F6ull, 0x5228B7FC970D9B64ull,
        0x522905C1B5CDDEC1ull, 0x522BE309C5E0CA43ull, 0x522AE25492635327ull, 0x522BD0E995BFBB50ull,
        0x522920FCCE1662F8ull, 0x522882EE0CE3C924ull, 0x5228248ABB0E30EDull, 0x522AA333CD953BF3ull,
        0x5229C0847D1B234Bull, 0x522B0A8E991F8364ull, 0x522889C6ED9FDB43ull, 0x522BE7199E99240Aull,
        0x522A1F18217947C7ull, 0x52284375AF86F10Cull, 0x52294CE2443019A4ull, 0x522987EFEBACB5D7ull,
        0x522B3D615F0A8E37ull, 0x52288AA90A6351B9ull, 0x5229E5A7DA3BBCCDull, 0x5229C9E87B216A87ull,
        0x522B46BDE95BC596ull, 0x5228038BA6F02132ull, 0x522B90BD6EC5266Bull, 0x5229DB56132A60B2ull,
        0x5228774BD317679Cull, 0x522B2A34E3211161ull, 0x522872200A2F8351ull, 0x522AF9C4909AEB59ull,
        0x5228A05761C71283ull, 0x5229B4371FAFBD74ull, 0x5228F5764DCE0709ull, 0x52289C0469C2A62Full,
        0x5229C2841A591F6Dull, 0x522847BA18281E88ull, 0x522AE288B030F594ull, 0x522B2F2157213EF5ull,
        0x52299A27C1433916ull, 0x522A2083EA335634ull, 0x52296BEAF6AF1381ull, 0x522BF4E4C1B96EE0ull,
        0x522861D66E7C778Dull, 0x522A6C69B3ECB9ADull, 0x52292C80F771F5CEull, 0x5228F4833108D1F3ull,
        0x522A73822F32512Full, 0x522B32AFD14C8700ull, 0x522AC7461B84363Eull, 0x522BC7807B34D73Aull,
        0x522AD9D5776F51A5ull, 0x5228BC83C4009C0Bull, 0x522BF99CA816F514ull, 0x5228890819C0B38Aull,
        0x522A96FC6ADF9DE3ull, 0x52293573E4E52412ull, 0x522A04D31A963F6Full, 0x522A529FECC3468Full,
        0x522B897163203ACAull, 0x52286A954E6A9251ull, 0x522BF5C3D592F566ull, 0x522A6249575958C9ull,
        0x52298191F0544CFCull, 0x5229E4821C6348F1ull,
    };

    ApplyLanguage oApplyLanguage = nullptr;
    ReloadLanguage oReloadLanguage = nullptr;
    SetSubtitleLanguage oSetSubtitleLanguage = nullptr;
    SetupFontGroup oSetupFontGroup = nullptr;
    LoadFontSlot gLoadFontSlot = nullptr;
    UnloadFontSlot gUnloadFontSlot = nullptr;
    GetNativeInstance gGetQuarkTable = nullptr;
    GetNativeInstance gGetSubtitleManager = nullptr;
    ReloadSubtitlePackages gReloadSubtitleBlocks = nullptr;
    ReloadSubtitlePackages gReloadSubtitleOptions = nullptr;
    void* gHookTargets[4]{};
    void** gFontSystem = nullptr;
    struct OwnedFont
    {
        std::atomic<void*> pointer{nullptr};
        std::atomic_int language{-1};
    };
    OwnedFont gOwnedFonts[8];
    std::mutex gAssetLock;
    thread_local unsigned tArabicSubtitleGlyphDepth = 0;
    wchar_t gIniPath[MAX_PATH]{};
    std::atomic_bool gInstalled{false};
    std::atomic_bool gWanted[kLanguageCount]{};
    std::atomic_int gRoutedLanguage{-1};
    std::atomic_int gSubtitleBank{-1};
    std::atomic_int gPendingSubtitleBank{-1};
    std::atomic_int gLogicalLanguage{-1};
    std::mutex gCaptionFontLock;
    struct DialogueNode { uint64_t identity; int language; };
    std::unordered_map<const void*, DialogueNode> gDialogueFontNodes;

    struct SavedSubtitleSlot { uint64_t identity; uint32_t original; uint32_t applied; };
    std::unordered_map<void*, SavedSubtitleSlot> gOriginalCaptionFont;
    // Keep the previous slot if the game reuses a live cinematic node.
    struct IntroSlot { void* node; uint32_t slot; uint32_t applied; };
    std::unordered_map<uint64_t, IntroSlot> gOriginalIntroFont;
    bool gSubtitlePacksReady[kLanguageCount]{};

    struct CaptionMetrics
    {
        float width;
        float height;
        float spacing;
        float lineSpacing;
    };

    struct alignas(16) CaptionFontGroup
    {
        const void* font;
        CaptionMetrics metrics;
        uint64_t reserved;
        float edge[4];
    };

    static_assert(offsetof(CaptionFontGroup, metrics) == 0x08);
    static_assert(offsetof(CaptionFontGroup, edge) == 0x20);
    static_assert(sizeof(CaptionFontGroup) == 0x30);

    // The Arabic addon's sbt-ara-M system font style. The English
    // sbt-sys-M palette uses -9 spacing, which collapses Arabic advances
    // if the model still reads that palette during its FFNT draw.
    constexpr CaptionFontGroup CaptionStyle(float size)
    {
        return {nullptr, {size, size, 0.0f, 17.0f}, 0, {0.25f, 0.13f, 0.28f, 1024.0f}};
    }
    constexpr CaptionFontGroup kTppCaptionStyle = CaptionStyle(29.0f);
    constexpr CaptionFontGroup kGzCaptionStyle = CaptionStyle(34.8f);
    // Full Arabic synthesizes its ruby group at 70% of the base size.
    // The stock English caption node has an explicit ruby group with -6
    // letter spacing, which would otherwise override the Arabic metrics.
    constexpr float kCaptionRubyScale = 0.7f;
    constexpr CaptionFontGroup kTppCaptionRubyStyle = CaptionStyle(29.0f * kCaptionRubyScale);
    constexpr CaptionFontGroup kGzCaptionRubyStyle = CaptionStyle(34.8f * kCaptionRubyScale);
    std::atomic<const CaptionFontGroup*> gCaptionStyle{&kTppCaptionStyle};

    template<typename T>
    T& At(void* object, size_t offset)
    {
        return *reinterpret_cast<T*>(static_cast<unsigned char*>(object) + offset);
    }

    template<typename T>
    const T& At(const void* object, size_t offset)
    {
        return *reinterpret_cast<const T*>(static_cast<const unsigned char*>(object) + offset);
    }

    uint64_t TextNodeIdentity(const void* node)
    {
        return uint64_t{At<uint32_t>(node, kNodeFontName)} << 32 | At<uint32_t>(node, 0x6c);
    }

    void* Address(HMODULE game, uintptr_t va)
    {
        return va ? reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(game) + va - kImageBase) : nullptr;
    }

    bool Matches(const void* p, const uint8_t* bytes, size_t n)
    {
        __try
        {
            return p && std::memcmp(p, bytes, n) == 0;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }
    }

    bool IniPath()
    {
        const DWORD size = GetModuleFileNameW(nullptr, gIniPath, MAX_PATH);
        if (!size || size >= MAX_PATH)
            return false;
        wchar_t* slash = std::wcsrchr(gIniPath, L'\\');
        if (!slash)
            return false;
        ++slash;
        return wcscpy_s(slash, MAX_PATH - (slash - gIniPath), L"MGSV_ExtendedLanguage.ini") == 0;
    }

    void* ReadSlot(unsigned slot = kFontSlot)
    {
        return gFontSystem && *gFontSystem ? At<void*>(*gFontSystem, 0x08 + slot * sizeof(void*)) : nullptr;
    }

    const CaptionFontGroup* CaptionStyleFor(const void* font)
    {
        // The shipped GZ font has a question-mark default (63) and
        // distinct ASCII advances. The Arabic joining patch does not
        // alter these ASCII records. A custom font keeps the TPP size.
        __try
        {
            if (!font || At<uint8_t>(font, 0x0a) != 53 ||
                At<uint16_t>(font, 0x0c) != '?' || At<uint16_t>(font, 0x0e) != 477)
                return &kTppCaptionStyle;
            const auto* records = At<const unsigned char*>(font, 0x18);
            if (!records)
                return &kTppCaptionStyle;
            unsigned matches = 0;
            for (size_t i = 0; i < 477 && matches < 3; ++i)
            {
                const auto* glyph = records + i * 20;
                const auto code = At<uint32_t>(glyph, 0) & 0x0FFFFFFFu;
                const auto advance = glyph[11];
                if ((code == '?' && advance == 20) || (code == '1' && advance == 23) ||
                    (code == ' ' && advance == 12))
                    ++matches;
            }
            return matches == 3 ? &kGzCaptionStyle : &kTppCaptionStyle;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return &kTppCaptionStyle;
        }
    }

    const wchar_t* PreferenceSection(int language)
    {
        return language == kArabic ? kArabicSection : kLanguageSection;
    }

    bool FontReady(int language)
    {
        if (!CanRoute(language))
            return false;
        const int slot = kProfiles[language].slot;
        if (slot < 0)
            return true; // The existing English UI has the full stock Latin font.
        const auto& owned = gOwnedFonts[slot];
        void* font = owned.pointer.load();
        return owned.language == language && font && ReadSlot(slot) == font;
    }

    bool SubtitlePacksReady(int language)
    {
        if (gSubtitlePacksReady[language])
            return true;
        const auto& profile = kProfiles[language];
        auto hasPacks = [](const auto& packs)
        {
            for (const uint64_t pack : packs)
                if (!FoxPackExists(pack, false))
                    return false;
            return true;
        };
        const bool ready = language == kArabic ? hasPacks(kArabicSubtitlePacks)
                         : language == kChinese ? hasPacks(kChineseSubtitlePacks)
                         : language == kKorean ? hasPacks(kKoreanSubtitlePacks)
                         : FoxPackExists(profile.primaryBlock, false) || FoxPackExists(profile.alternateBlock, false);
        if (!ready)
            return false;
        gSubtitlePacksReady[language] = true;
        return true;
    }

    bool PrepareSubtitleAssets(int language, bool apply)
    {
        if (!CanRoute(language) || !gInstalled || !FoxAssetLookupReady())
            return false;
        std::lock_guard<std::mutex> lock(gAssetLock);
        if (!SubtitlePacksReady(language))
            return false;
        const auto& profile = kProfiles[language];
        if (profile.slot < 0)
            return true;
        if (!gFontSystem || !*gFontSystem)
            return false;
        if (FontReady(language))
            return true;
        const auto slot = static_cast<unsigned>(profile.slot);
        auto& owned = gOwnedFonts[slot];
        void* present = ReadSlot(slot);
        if ((present && present != owned.pointer.load()) ||
            !FoxAssetExists(profile.fontCode))
            return false;
        if (!apply)
            return true;
        if (present)
        {
            // Shared Chinese/Korean slot. Native unload takes the renderer
            // lock and unregisters cached glyphs before freeing the font.
            owned.language.store(-1);
            gUnloadFontSlot(slot);
            if (ReadSlot(slot))
                return false;
            owned.pointer.store(nullptr);
        }
        gLoadFontSlot(slot, profile.font, nullptr);
        void* loaded = ReadSlot(slot);
        if (!loaded)
            return false;
        if (language == kArabic)
            gCaptionStyle.store(CaptionStyleFor(loaded));
        owned.pointer.store(loaded);
        owned.language.store(language);
        return true;
    }

    bool RequestedSubtitlesOnly(int selected)
    {
        return CanRoute(selected) && gWanted[selected] && PrepareSubtitleAssets(selected, true);
    }

    int CurrentInterfaceLanguage()
    {
        char code[8]{};
        if (!RL_ReadInterfaceCode(code))
            return -1;
        for (int i = 0; i < kLanguageCount; ++i)
            if (std::strcmp(code, kProfiles[i].uiCode) == 0)
                return i;
        return std::strcmp(code, "chn") == 0 ? kChinese : -1;
    }

    int NativeAppliedLanguage()
    {
        // This is the same getter UiDepend uses in its phase-zero comparison.
        __try
        {
            const auto* table = gGetQuarkTable();
            const auto* system = table ? At<const void*>(table, 0x98) : nullptr;
            const auto* mode = system ? At<const void*>(system, 0x40) : nullptr;
            void* service = mode ? At<void*>(mode, 0x50) : nullptr;
            if (!service)
                return -1;
            const auto* vtable = At<const void*>(service, 0);
            const auto getApplied = At<GetUiLanguage>(vtable, 0x268);
            return getApplied(service);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return -1;
        }
    }

    int SelectSubtitleMode(int selected, bool only)
    {
        gLogicalLanguage.store(selected);
        return gRoutedLanguage.exchange(only ? selected : -1);
    }

    void RefreshSubtitlesForMatchingInterface(int selected, bool only)
    {
        const int previous = SelectSubtitleMode(selected, only);
        const int current = only ? selected : -1;
        if (previous == current && gPendingSubtitleBank != selected &&
            (!only || gSubtitleBank == selected))
            return;
        gPendingSubtitleBank.store(selected);
        if (void* mgr = gGetSubtitleManager())
        {
            int result = -1;
            oSetSubtitleLanguage(mgr, &result, SubtitleBankAlias(selected));
            if (result == 0)
            {
                gSubtitleBank.store(selected);
                gPendingSubtitleBank.store(-1);
                gReloadSubtitleBlocks(mgr);
                gReloadSubtitleOptions(mgr);
            }
        }
    }

    void __fastcall OnApplyLanguage(int selected)
    {
        const bool only = RequestedSubtitlesOnly(selected);
        SelectSubtitleMode(selected, only);
        gSubtitleBank.store(-1);
        gPendingSubtitleBank.store(only ? selected : -1);
        oApplyLanguage(ResourceLanguage(selected, only));
    }

    bool __fastcall OnReloadLanguage(void* state, void* ui, int selected)
    {
        if (Valid(selected) && At<int>(state, kLanguagePhase) == 0)
        {
            const bool only = RequestedSubtitlesOnly(selected);
            if (gWanted[selected] || gRoutedLanguage.load() >= 0 || gPendingSubtitleBank.load() >= 0)
            {
                const int active = NativeAppliedLanguage();
                if (Valid(active))
                {
                    const int targetUi = ResourceLanguage(selected, only);
                    int activeUi = CurrentInterfaceLanguage();
                    if (!Valid(activeUi))
                        activeUi = active;
                    if (targetUi == activeUi)
                    {
                        // Keep the native UI graph and update the selected
                        // subtitle banks, even if both modes use English UI.
                        const bool done = oReloadLanguage(state, ui, active);
                        if (done)
                            RefreshSubtitlesForMatchingInterface(selected, only);
                        return done;
                    }
                    // Request the engine's own teardown only when the
                    // effective UI language is changing.
                    const int compare = targetUi != active ? targetUi : active == kEnglish ? kArabic : kEnglish;
                    return oReloadLanguage(state, ui, compare);
                }
            }
        }
        const bool done = oReloadLanguage(state, ui, selected);
        if (done && gRoutedLanguage.load() < 0)
        {
            std::lock_guard<std::mutex> lock(gCaptionFontLock);
            gOriginalCaptionFont.clear();
            gDialogueFontNodes.clear();
        }
        return done;
    }

    int* __fastcall OnSetSubtitleLanguage(void* mgr, int* result, uint64_t stock)
    {
        const int routed = gRoutedLanguage.load();
        const int wanted = CanRoute(routed) ? routed : gPendingSubtitleBank.load();
        int* assigned = oSetSubtitleLanguage(mgr, result, Valid(wanted) ? SubtitleBankAlias(wanted) : stock);
        if (assigned && *assigned == 0 && Valid(wanted))
        {
            gSubtitleBank.store(wanted);
            int pending = wanted;
            gPendingSubtitleBank.compare_exchange_strong(pending, -1);
        }
        return assigned;
    }

    int RoutedFontSlot()
    {
        const int language = gRoutedLanguage.load();
        return gSubtitleBank == language && FontReady(language) ? kProfiles[language].slot : -1;
    }

    void SelectNodeFont(void* node, int targetSlot)
    {
        auto& slot = At<uint32_t>(node, kNodeFontId);
        const auto identity = TextNodeIdentity(node);
        const auto previous = gOriginalCaptionFont.find(node);
        if (previous != gOriginalCaptionFont.end())
        {
            if (previous->second.identity == identity && slot == previous->second.applied)
                slot = previous->second.original;
            gOriginalCaptionFont.erase(previous);
        }
        if (targetSlot >= 0 && slot != static_cast<unsigned>(targetSlot))
        {
            gOriginalCaptionFont.emplace(node, SavedSubtitleSlot{identity, slot, static_cast<unsigned>(targetSlot)});
            slot = static_cast<unsigned>(targetSlot);
        }
    }

    void __fastcall OnSetupFontGroup(void* node, void* output)
    {
        const auto log = DialogueLog::FontForNode(node);
        const int routedSlot = RoutedFontSlot();
        if (log != DialogueLog::Font::Unrelated)
        {
            const bool translated = !MissionIntro::Current() && routedSlot >= 0 &&
                ((log == DialogueLog::Font::Arabic && RL_ArabicSubtitleFontReady()) ||
                 (log == DialogueLog::Font::Selected && !RL_UsesArabicSubtitleLayout()));
            {
                std::lock_guard<std::mutex> lock(gCaptionFontLock);
                SelectNodeFont(node, translated ? routedSlot : -1);
                if (translated)
                    gDialogueFontNodes.insert_or_assign(node, DialogueNode{TextNodeIdentity(node), gRoutedLanguage.load()});
                else
                    gDialogueFontNodes.erase(node);
            }
            const ArabicSubtitleCaptionStyleScope logStyle(translated ? node : nullptr);
            oSetupFontGroup(node, output);
            return;
        }
        const auto group = At<uint32_t>(node, kNodeFontName);
        const bool caption = group == kCaptionFontGroup;
        const auto intro = MissionIntro::Current() ? MissionIntro::NodeFont(group, At<uint32_t>(node, 0x6C))
                                                 : MissionIntro::Font::Unrelated;
        if (intro != MissionIntro::Font::Unrelated)
            MissionIntro::SetNodeSlot(node, intro == MissionIntro::Font::Selected && RL_SelectedSubtitleFontReady());
        if (caption)
        {
            std::lock_guard<std::mutex> lock(gCaptionFontLock);
            SelectNodeFont(node, routedSlot);
        }
        const ArabicSubtitleCaptionStyleScope captionStyle(caption && routedSlot >= 0 ? node : nullptr);
        oSetupFontGroup(node, output);
    }

    struct Hook
    {
        uintptr_t va;
        const uint8_t* code;
        size_t size;
        void* detour;
        void** original;
    };
}

int RL_SelectedSubtitleLanguage()
{
    const int logical = gLogicalLanguage.load();
    return Valid(logical) ? logical : CurrentInterfaceLanguage();
}

bool RL_SubtitleLanguageOptionAvailable(int pendingLanguageId)
{
    const int confirmed = RL_SelectedSubtitleLanguage();
    return gInstalled && CanRoute(confirmed) && (pendingLanguageId < 0 || pendingLanguageId == confirmed) &&
           (gWanted[confirmed] || PrepareSubtitleAssets(confirmed, false));
}

bool RL_SubtitlesOnlyEnabled()
{
    const int selected = RL_SelectedSubtitleLanguage();
    return CanRoute(selected) && gWanted[selected];
}

bool RL_SetSubtitlesOnlyEnabled(bool enabled)
{
    const int selected = RL_SelectedSubtitleLanguage();
    if (!gInstalled || !CanRoute(selected) || (enabled && !PrepareSubtitleAssets(selected, false)))
        return false;
    if (enabled == gWanted[selected])
        return true;
    if (!WritePrivateProfileStringW(PreferenceSection(selected), kProfiles[selected].preference,
                                    enabled ? L"1" : L"0", gIniPath))
    {
        Log("[SubtitleTranslationMode] could not save the Display setting.\n");
        return false;
    }
    gWanted[selected].store(enabled);
    return true;
}

bool RL_UsesArabicSubtitleLayout()
{
    return gRoutedLanguage == kArabic && gSubtitleBank == kArabic;
}

void MissionIntro::SetNodeSlot(void* node, bool translated, unsigned row)
{
    if (!node)
        return;
    const int target = translated ? RoutedFontSlot() : -1;
    std::lock_guard<std::mutex> lock(gCaptionFontLock);
    auto& slot = At<uint32_t>(node, kNodeFontId);
    const uint64_t key = (uint64_t{row} << 32) | At<uint32_t>(node, 0x6C);
    const auto original = gOriginalIntroFont.find(key);
    if (original != gOriginalIntroFont.end())
    {
        if (original->second.node == node && slot == original->second.applied)
            slot = original->second.slot;
        gOriginalIntroFont.erase(original);
    }
    if (target >= 0 && slot != static_cast<unsigned>(target))
    {
        gOriginalIntroFont.emplace(key, IntroSlot{node, slot, static_cast<unsigned>(target)});
        slot = static_cast<unsigned>(target);
    }
}

bool RL_SelectedSubtitleFontReady()
{
    const int language = gRoutedLanguage.load();
    return gSubtitleBank == language && FontReady(language);
}

bool RL_ArabicSubtitleFontReady()
{
    return RL_UsesArabicSubtitleLayout() && FontReady(kArabic);
}

bool RL_IsArabicSubtitleFont(uint32_t fontId)
{
    return fontId == kFontSlot && RL_ArabicSubtitleFontReady();
}

bool RL_IsRoutedSubtitleNode(const void* node)
{
    if (!node)
        return false;
    const int slot = RoutedFontSlot();
    if (slot < 0)
        return false;
    if (At<uint32_t>(node, kNodeFontName) == kCaptionFontGroup)
        return true;
    if (At<uint32_t>(node, kNodeFontId) != static_cast<unsigned>(slot))
        return false;
    std::lock_guard<std::mutex> lock(gCaptionFontLock);
    const auto found = gDialogueFontNodes.find(node);
    return found != gDialogueFontNodes.end() && found->second.identity == TextNodeIdentity(node) &&
           found->second.language == gRoutedLanguage;
}

void RL_RestoreInactiveSubtitleNodeFont(void* node)
{
    if (!node || At<uint32_t>(node, kNodeFontId) < kFontSlot)
        return;
    const int activeSlot = RoutedFontSlot();
    const auto identity = TextNodeIdentity(node);
    std::lock_guard<std::mutex> lock(gCaptionFontLock);
    const auto original = gOriginalCaptionFont.find(node);
    if (original == gOriginalCaptionFont.end() || original->second.identity != identity)
        return;
    bool active = activeSlot >= 0 && static_cast<unsigned>(activeSlot) == original->second.applied;
    const auto dialogue = gDialogueFontNodes.find(node);
    if (dialogue != gDialogueFontNodes.end())
        active = active && dialogue->second.language == gRoutedLanguage;
    if (!active)
    {
        SelectNodeFont(node, -1);
        gDialogueFontNodes.erase(node);
    }
}

bool RL_IsArabicSubtitleNode(const void* node)
{
    return RL_UsesArabicSubtitleLayout() && RL_IsRoutedSubtitleNode(node);
}

bool RL_IsArabicSubtitleCacheGlyph(uint32_t cacheKey, const void* atlas)
{
    if (!RL_UsesArabicSubtitleLayout())
        return false;

    // The renderer consumes glyphs after the caption node has submitted them,
    // possibly on a different worker. The native cache key carries the FontData
    // cache ID, independently of the slot index or the current interface font.
    __try
    {
        const void* font = gOwnedFonts[kFontSlot].pointer.load();
        return font && ReadSlot() == font &&
               (cacheKey & kCacheFontMask) == (uint32_t{At<uint8_t>(font, kFontCacheId)} << kCacheFontShift) &&
               (!atlas || atlas == At<const void*>(font, kFontAtlas));
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return false;
    }
}

ArabicSubtitleCaptionStyleScope::ArabicSubtitleCaptionStyleScope(void* node)
{
    if (!RL_IsRoutedSubtitleNode(node))
        return;
    const int language = gRoutedLanguage.load();
    if (!CanRoute(language) || kProfiles[language].slot < 0)
        return;
    node_ = node;
    originalFontSlot_ = At<uint32_t>(node_, kNodeFontId);
    appliedFontSlot_ = static_cast<unsigned>(kProfiles[language].slot);
    At<uint32_t>(node_, kNodeFontId) = appliedFontSlot_;
    auto& overrideMetrics = At<const void*>(node_, kNodeFontMetricsOverride);
    auto& group = At<const void*>(node_, kNodeFontGroup);
    auto& ruby = At<const void*>(node_, kNodeRubyFontGroup);
    previousOverride_ = overrideMetrics;
    previousGroup_ = group;
    previousRubyGroup_ = ruby;
    if (language != kArabic)
    {
        // Keep native ruby and log sizes. Match the stock Japanese/Russian
        // caption palette while the surrounding UI uses its English palette.
        if (At<uint32_t>(node_, kNodeFontName) == kCaptionFontGroup && group &&
            (language == kJapanese || language == kRussian))
        {
            auto localized = *static_cast<const CaptionFontGroup*>(group);
            localized.metrics = language == kJapanese ? CaptionMetrics{28, 32, -8, -4}
                                                       : CaptionMetrics{27, 27, -10, -4};
            const auto* style = new (dialogueBase_) CaptionFontGroup(localized);
            appliedGroup_ = style;
            if (overrideMetrics)
                overrideMetrics = &style->metrics;
            group = style;
        }
        return;
    }
    const auto* style = gCaptionStyle.load();
    if (At<uint32_t>(node_, kNodeFontName) != kCaptionFontGroup)
    {
        // Keep the transcript box's own sizes and edge style. Drop the
        // Latin font and negative spacing only on the dialogue text node.
        auto log = group ? *static_cast<const CaptionFontGroup*>(group) : CaptionStyle(20.0f);
        if (overrideMetrics && (At<uint16_t>(node_, 0x90) & 0x200))
            log.metrics = *static_cast<const CaptionMetrics*>(overrideMetrics);
        log.font = nullptr;
        log.metrics.spacing = 0.0f;
        if (log.metrics.lineSpacing < 0.0f)
            log.metrics.lineSpacing = 0.0f;
        auto gloss = log;
        gloss.metrics.width *= kCaptionRubyScale;
        gloss.metrics.height *= kCaptionRubyScale;
        static_assert(sizeof(dialogueBase_) == sizeof(CaptionFontGroup));
        static_assert(sizeof(dialogueRuby_) == sizeof(CaptionFontGroup));
        style = new (dialogueBase_) CaptionFontGroup(log);
        appliedRubyGroup_ = new (dialogueRuby_) CaptionFontGroup(gloss);
    }
    else
    {
        appliedRubyGroup_ = style == &kGzCaptionStyle ? &kGzCaptionRubyStyle : &kTppCaptionRubyStyle;
    }
    appliedGroup_ = style;
    if (overrideMetrics)
        overrideMetrics = &style->metrics;
    group = style;
    ruby = appliedRubyGroup_;
}

ArabicSubtitleCaptionStyleScope::~ArabicSubtitleCaptionStyleScope()
{
    if (!node_)
        return;
    auto& overrideMetrics = At<const void*>(node_, kNodeFontMetricsOverride);
    auto& group = At<const void*>(node_, kNodeFontGroup);
    const auto* style = static_cast<const CaptionFontGroup*>(appliedGroup_);
    if (style && overrideMetrics == &style->metrics)
        overrideMetrics = previousOverride_;
    if (style && group == style)
        group = previousGroup_;
    auto& ruby = At<const void*>(node_, kNodeRubyFontGroup);
    if (appliedRubyGroup_ && ruby == appliedRubyGroup_)
        ruby = previousRubyGroup_;
    auto& slot = At<uint32_t>(node_, kNodeFontId);
    if (slot == appliedFontSlot_)
        slot = originalFontSlot_;
}

bool RL_IsInArabicSubtitleGlyphScope()
{
    return tArabicSubtitleGlyphDepth != 0;
}

ArabicSubtitleGlyphScope::ArabicSubtitleGlyphScope(bool enable) : enabled_(enable)
{
    if (enabled_)
        ++tArabicSubtitleGlyphDepth;
}

ArabicSubtitleGlyphScope::~ArabicSubtitleGlyphScope()
{
    if (enabled_)
        --tArabicSubtitleGlyphDepth;
}

bool InstallSubtitleLanguageOverride(HMODULE game)
{
    if (!game || gGameBuild == GameBuild::Unknown || !gAddr.FontSystemInstance ||
        !RL_HasArabicSubtitleSingleTextScope() || !RL_HasArabicSubtitleLayoutScope() || !IniPath())
        return false;
    const bool japanese = gGameBuild == GameBuild::Japanese;
    const Addresses& va = japanese ? kJapaneseAddresses : kEnglishAddresses;
    const auto* unloadCode = japanese ? kJapaneseUnloadCode : kEnglishUnloadCode;
    const auto* managerCode = japanese ? kGetJapaneseManagerCode : kGetEnglishManagerCode;
    void* fontUnload = Address(game, va.fontUnload);
    void* fontLoad = Address(game, va.fontLoad);
    if (!Matches(fontUnload, unloadCode, sizeof(kEnglishUnloadCode)) ||
        !Matches(Address(game, kNativeSubtitleLanguageIds), reinterpret_cast<const uint8_t*>(kNativeBankAliases),
                 sizeof(kNativeBankAliases)) ||
        !Matches(fontLoad, kFontLoadCode, sizeof(kFontLoadCode)) ||
        !Matches(Address(game, va.reload + 0x46), kReadActiveUiCode, sizeof(kReadActiveUiCode)) ||
        !Matches(Address(game, va.quarkTable), kQuarkTableCode, sizeof(kQuarkTableCode)) ||
        !Matches(Address(game, va.subtitleManager), managerCode, sizeof(kGetEnglishManagerCode)) ||
        !Matches(Address(game, va.reloadSubtitleBlocks), kReloadSubtitleCode, sizeof(kReloadSubtitleCode)) ||
        !Matches(Address(game, va.reloadSubtitleOptions), kReloadSubtitleCode, sizeof(kReloadSubtitleCode)))
        return false;
    const Hook hooks[] = {
        {va.apply, kApplyCode, sizeof(kApplyCode), reinterpret_cast<void*>(&OnApplyLanguage), reinterpret_cast<void**>(&oApplyLanguage)},
        {va.reload, kReloadCode, sizeof(kReloadCode), reinterpret_cast<void*>(&OnReloadLanguage), reinterpret_cast<void**>(&oReloadLanguage)},
        {va.textSetter, kTextSetterCode, sizeof(kTextSetterCode), reinterpret_cast<void*>(&OnSetSubtitleLanguage), reinterpret_cast<void**>(&oSetSubtitleLanguage)},
        {va.fontSetup, kFontSetupCode, sizeof(kFontSetupCode), reinterpret_cast<void*>(&OnSetupFontGroup), reinterpret_cast<void**>(&oSetupFontGroup)},
    };
    for (const Hook& hook : hooks)
        if (!Matches(Address(game, hook.va), hook.code, hook.size))
            return false;
    gFontSystem = static_cast<void**>(Address(game, gAddr.FontSystemInstance));
    gLoadFontSlot = reinterpret_cast<LoadFontSlot>(fontLoad);
    gUnloadFontSlot = reinterpret_cast<UnloadFontSlot>(fontUnload);
    gGetQuarkTable = reinterpret_cast<GetNativeInstance>(Address(game, va.quarkTable));
    gGetSubtitleManager = reinterpret_cast<GetNativeInstance>(Address(game, va.subtitleManager));
    gReloadSubtitleBlocks = reinterpret_cast<ReloadSubtitlePackages>(Address(game, va.reloadSubtitleBlocks));
    gReloadSubtitleOptions = reinterpret_cast<ReloadSubtitlePackages>(Address(game, va.reloadSubtitleOptions));
    for (int i = 1; i < kLanguageCount; ++i)
        gWanted[i].store(GetPrivateProfileIntW(PreferenceSection(i), kProfiles[i].preference, 0, gIniPath) == 1);
    size_t i = 0;
    for (const Hook& hook : hooks)
    {
        void* target = Address(game, hook.va);
        if (MH_CreateHook(target, hook.detour, hook.original) != MH_OK)
        {
            RemoveSubtitleLanguageOverride();
            return false;
        }
        gHookTargets[i++] = target;
        if (MH_EnableHook(target) != MH_OK)
        {
            RemoveSubtitleLanguageOverride();
            return false;
        }
    }
    gInstalled.store(true);
    return true;
}

void RemoveSubtitleLanguageOverride()
{
    gInstalled.store(false);
    gRoutedLanguage.store(-1);
    gLogicalLanguage.store(-1);
    gSubtitleBank.store(-1);
    gPendingSubtitleBank.store(-1);
    for (void*& target : gHookTargets)
    {
        if (!target)
            continue;
        MH_DisableHook(target);
        MH_RemoveHook(target);
        target = nullptr;
    }
}
