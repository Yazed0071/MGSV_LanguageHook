#include "pch.h"
#include "AddressSet.h"
#include "LanguageProfile.h"
#include "SubtitleDisplayOption.h"
#include "SubtitleLanguageOverride.h"
#include "log.h"

namespace
{
    // SetKeySettingMenu builds up to 16 rows. Its count excludes OK/Cancel/Default
    // while SetListMenu runs, then includes that last entry during input and Apply.
    constexpr int kDisplay = 1;
    constexpr int kLanguage = 0x17;
    constexpr int kSubtitleDisplay = 0x18;
    constexpr int kTranslation = 0x524C; // Outside the game and V Framework item ranges.
    constexpr int kMaxRows = 16;
    constexpr int kMaxLanguages = 11;

    using Menu = uint8_t*;
    template <typename T> T& Field(Menu menu, size_t offset)
    {
        return *reinterpret_cast<T*>(menu + offset);
    }

    struct Row
    {
        int item, original, current, choices, defaultValue;
        uint8_t layout[0x28 - 5 * sizeof(int)];
        Menu labelNode, valueNode;
        uint8_t animation[0x18];
        uint8_t text[0x20]; // fox::KernelString, owned and destroyed by the game.
    };
    static_assert(sizeof(Row) == 0x70, "KeySettingEvCall::SelectTextInfo");

    Row& At(Menu menu, int index) { return Field<Row>(menu, 0xBF8 + sizeof(Row) * index); }
    int& Count(Menu menu) { return Field<int>(menu, 0xE8); }
    bool Display(Menu menu) { return menu && Field<int>(menu, 0xC4) == kDisplay; }

    // The popup order differs between editions. SetDecideParam uses this
    // same choice-to-ID map, including the restored languages.
    int LanguageId(Menu menu, int choice)
    {
        const auto& language = At(menu, 0);
        if (choice < 0 || choice >= language.choices || language.choices > kMaxLanguages)
            return -1;
        return Field<int>(menu, 0x1370 + choice * 0x10);
    }

    // The native builder filters Language (0x17) before OpenRow. Follow that
    // result on every page, including a reused menu with old row data.
    bool HasLanguage(Menu menu)
    {
        return Display(menu) && Count(menu) > 0 && Count(menu) <= kMaxRows && At(menu, 0).item == kLanguage;
    }

    int ConfirmedLanguage(Menu menu)
    {
        if (!HasLanguage(menu) || At(menu, 0).choices < 2)
            return -1;
        const int selected = RL_SelectedSubtitleLanguage();
        if (selected <= 0 || selected >= kMaxLanguages)
            return -1;
        return LanguageId(menu, At(menu, 0).current) == selected ? selected : -1;
    }

    struct Text
    {
        const char* code;
        const char* label;
        const char* choices[2];
        const char* help;
        const char* locked;
    };

    // Read the loaded interface, independent of the subtitle language or preview.
    constexpr Text kText[] = {
        { "eng", "Translation", { "Subtitles and UI", "Subtitles Only" },
          "Select Subtitles Only to use English menus.", "Confirm a language other than English." },
        // Pre-shaped with arvisual.visual, like the Arabic menu LNG2 entries.
        // نطاق الترجمة / الواجهة والترجمة / الترجمة فقط
        { "ara", u8"ﺔﻤﺟﺮﺘﻟﺍ ﻕﺎﻄﻧ", { u8"ﺔﻤﺟﺮﺘﻟﺍﻭ ﺔﻬﺟﺍﻮﻟﺍ", u8"ﻂﻘﻓ ﺔﻤﺟﺮﺘﻟﺍ" },
          u8".\"ﻂﻘﻓ ﺔﻤﺟﺮﺘﻟﺍ\" ﺭﺎﻴﺘﺧﺍ ﺪﻨﻋ ﺔﻳﺰﻴﻠﺠﻧﻹﺎﺑ ﺔﻬﺟﺍﻮﻟﺍ ﺮﻬﻈﺗ",
          u8".ﺭﺎﻴﺘﺧﻻﺍ ﺪّﻛﺃ ﻢﺛ ﺔﻳﺰﻴﻠﺠﻧﻹﺍ ﺮﻴﻏ ﺔﻐﻟ ﺮﺘﺧﺍ" },
        { "fre", "Traduction", { "Sous-titres et menus", "Sous-titres seuls" },
          u8"Choisissez Sous-titres seuls pour les menus en anglais.", "Confirmez une langue autre que l'anglais." },
        { "ger", u8"Übersetzung", { u8"Untertitel und Menüs", "Nur Untertitel" },
          u8"Wähle Nur Untertitel für englische Menüs.", u8"Bestätige eine andere Sprache als Englisch." },
        { "ita", "Traduzione", { "Sottotitoli e menu", "Solo sottotitoli" },
          "Scegli Solo sottotitoli per i menu in inglese.", "Conferma una lingua diversa dall'inglese." },
        { "por", u8"Tradução", { "Legendas e menus", "Apenas legendas" },
          u8"Selecione Apenas legendas para usar menus em inglês.", u8"Confirme um idioma diferente do inglês." },
        { "rus", u8"Перевод", { u8"Субтитры и меню", u8"Только субтитры" },
          u8"Выберите \"Только субтитры\" для меню на английском языке.", u8"Подтвердите выбор языка, отличного от английского." },
        { "jpn", u8"翻訳範囲", { u8"字幕とメニュー", u8"字幕のみ" },
          u8"「字幕のみ」を選ぶとメニューは英語になります。", u8"英語以外の言語を選んで決定してください。" },
        { "cht", u8"翻譯範圍", { u8"字幕與選單", u8"僅字幕" },
          u8"選擇「僅字幕」時，選單將使用英語。", u8"請選擇英語以外的語言並確認。" },
        { "kor", u8"번역 범위", { u8"자막과 메뉴", u8"자막만" },
          u8"자막만 선택하면 메뉴는 영어로 표시됩니다.", u8"영어 이외의 언어를 선택하고 확인하세요." },
        { "spa", u8"Traducción", { u8"Subtítulos y menús", u8"Solo subtítulos" },
          u8"Elige Solo subtítulos para ver los menús en inglés.", u8"Confirma un idioma distinto del inglés." },
    };
    static_assert(_countof(kText) == kMaxLanguages, "Every language needs a Display label");

    const Text& CurrentText()
    {
        char code[8] = {};
        if (RL_ReadInterfaceCode(code))
        {
            if (std::strcmp(code, "chn") == 0)
                std::memcpy(code, "cht", 4);
            for (const auto& entry : kText)
                if (std::strcmp(code, entry.code) == 0)
                    return entry;
        }
        return kText[RL_UsesArabicScript() ? 1 : 0];
    }

    using SetListMenu = const char* (__fastcall*)(Menu, Row*);
    using GetListInfoText = const char* (__fastcall*)(Menu, int);
    using DisplayValue = void (__fastcall*)(Menu, Row*);
    using MenuCall = void (__fastcall*)(Menu);
    using ChangeRowValue = bool (__fastcall*)(Menu);
    using Format = void (__cdecl*)(void*, const char*, ...);
    struct Native
    {
        SetListMenu open;
        GetListInfoText help;
        DisplayValue value;
        MenuCall decide;
        ChangeRowValue change;
        Format format;
    } game{};

    bool HasOption(Menu menu)
    {
        return HasLanguage(menu) && Count(menu) >= 3 && At(menu, 1).item == kTranslation;
    }

    // UI_sys_pus_opt_list_body animations target the parents of the two
    // text nodes. Dim only these leaves. Reusing a row on another settings
    // page must restore the previous alpha, including a custom model's value.
    struct Tint
    {
        Menu node = nullptr;
        float original = 0, applied = 0;

        void Set(Menu current, uint32_t expectedName, bool dim)
        {
            if (!current || (!dim && current != node) || Field<uint32_t>(current, 0x6C) != expectedName)
                return;
            auto& alpha = Field<float>(current, 0x5C);
            if (current == node && alpha == applied)
            {
                if (dim)
                    return;
                alpha = original;
            }
            node = dim ? current : nullptr;
            if (dim)
            {
                original = alpha;
                alpha = applied = original * 0.45f;
            }
        }
    };

    // A pending language disables the native selector without losing an
    // uncommitted mode edit. Menu actions may run on different workers.
    SRWLOCK choiceLock = SRWLOCK_INIT;
    struct Choice
    {
        Menu owner;
        int language, original, draft;
        bool editable;
        Tint label, value;

        void Dim(Row& row, bool dim)
        {
            label.Set(row.labelNode, 0x04D3F3AB, dim);
            value.Set(row.valueNode, 0x2280209B, dim);
        }
    } choice{};

    void BeginPage(Menu menu)
    {
        // Never dereference an old node. Only compare against this live row.
        AcquireSRWLockExclusive(&choiceLock);
        choice.Dim(At(menu, 1), false);
        choice = {};
        ReleaseSRWLockExclusive(&choiceLock);
    }

    enum class Edit { Open, Refresh, Read };
    int SyncOption(Menu menu, Edit edit)
    {
        auto& row = At(menu, 1);
        const int confirmed = ConfirmedLanguage(menu);
        const bool available = confirmed > 0 && RL_SubtitleLanguageOptionAvailable(confirmed);
        const int selected = RL_SelectedSubtitleLanguage();
        const int initial = edit == Edit::Open && selected > 0 && RL_SubtitlesOnlyEnabled() ? 1 : 0;
        AcquireSRWLockExclusive(&choiceLock);
        if (edit == Edit::Open)
        {
            choice.owner = menu;
            choice.language = selected;
            choice.original = choice.draft = initial;
            choice.editable = false;
        }
        const bool enabled = choice.owner == menu && confirmed == choice.language && available;
        if (enabled && choice.editable && edit == Edit::Read && (row.current == 0 || row.current == 1))
            choice.draft = row.current;
        choice.editable = enabled;
        // A single entry at zero makes both native arrow checks select the
        // end animation. Keep a disabled mode out of the unsaved-change test.
        row.choices = enabled ? 2 : 1;
        row.original = enabled ? choice.original : 0;
        row.current = enabled ? choice.draft : 0;
        row.defaultValue = 0;
        choice.Dim(row, !enabled);
        const int value = choice.draft;
        ReleaseSRWLockExclusive(&choiceLock);
        return value;
    }

    bool Editable(Menu menu)
    {
        if (!HasOption(menu))
            return false;
        const int confirmed = ConfirmedLanguage(menu);
        AcquireSRWLockShared(&choiceLock);
        const bool enabled = choice.owner == menu && choice.editable && choice.language == confirmed;
        ReleaseSRWLockShared(&choiceLock);
        return enabled;
    }

    const char* __fastcall OpenRow(Menu menu, Row* row, int* items)
    {
        if (!menu || !row || !items)
            return game.open(menu, row);

        const bool first = row == &At(menu, 0);
        if (first)
            BeginPage(menu);
        if (!Display(menu))
            return game.open(menu, row);
        if (row->item == kTranslation && row == &At(menu, 1))
        {
            if (!HasOption(menu))
                return nullptr;
            SyncOption(menu, Edit::Open);
            return CurrentText().label;
        }

        const char* label = game.open(menu, row);
        int& count = Count(menu);
        if (!label || !first || !HasLanguage(menu) || count < 2 || count >= kMaxRows - 1 || items[0] != kLanguage)
            return label;

        // In Subtitles Only the resource language is English. Keep Language
        // on the actual logical selection, even if GameConfig reports English.
        if (row->choices > 0 && row->choices <= kMaxLanguages)
        {
            const int selected = RL_SelectedSubtitleLanguage();
            for (int i = 0; selected >= 0 && i < row->choices; ++i)
                if (LanguageId(menu, i) == selected)
                {
                    row->current = row->original = i;
                    break;
                }
        }
        for (int i = 0; i < count; ++i)
            if (items[i] == kTranslation)
                return label;
        std::memmove(items + 2, items + 1, (count - 1) * sizeof(int));
        items[1] = kTranslation;
        ++count;
        return label;
    }

    const char* __fastcall RowHelp(Menu menu, int item)
    {
        if (item != kTranslation || !HasOption(menu))
            return game.help(menu, item);
        const auto& text = CurrentText();
        return Editable(menu) ? text.help : text.locked;
    }

    void ShowOption(Menu menu, Edit edit)
    {
        auto& row = At(menu, 1);
        const int value = SyncOption(menu, edit);
        game.format(row.text, "%s", CurrentText().choices[value]);
        game.value(menu, &row);
    }

    void __fastcall ShowValue(Menu menu, Row* row)
    {
        if (row && row->item == kTranslation)
        {
            if (HasOption(menu) && row == &At(menu, 1))
                ShowOption(menu, Edit::Read);
            return;
        }
        game.value(menu, row);
        // The native Defaults loop resets Language before it resets this
        // row. Re-enable first if that brings a preview back to the confirmed ID.
        if (HasOption(menu) && row == &At(menu, 0) && row->item == kLanguage)
            SyncOption(menu, Edit::Refresh);
    }

    void __fastcall ChangedValue(Menu menu, Row* row)
    {
        if (row && row->item == kTranslation)
        {
            // Ignore late callbacks after focus, page or language has changed.
            if (HasOption(menu) && row == &At(menu, 1))
                ShowOption(menu, Field<int>(menu, 0xEC) == 1 ? Edit::Read : Edit::Refresh);
            return;
        }
        game.value(menu, row);
        if (HasOption(menu) && row == &At(menu, 0) && row->item == kLanguage)
            ShowOption(menu, Edit::Refresh); // Keep the shared language selector intact.
    }

    bool __fastcall ChangeValue(Menu menu)
    {
        // UpdateKeySetting funnels horizontal input through ChangeRowValue.
        // Block it before it writes +8, animates an arrow or plays a sound.
        if (Display(menu) && Field<int>(menu, 0xEC) == 1 && At(menu, 1).item == kTranslation && !Editable(menu))
            return false;
        return game.change(menu);
    }

    void __fastcall Apply(Menu menu)
    {
        bool changed = false;
        const int selected = HasOption(menu) ? ConfirmedLanguage(menu) : -1;
        if (selected > 0 && Editable(menu))
        {
            AcquireSRWLockShared(&choiceLock);
            const bool only = choice.draft == 1;
            ReleaseSRWLockShared(&choiceLock);
            if (only != RL_SubtitlesOnlyEnabled())
            {
                changed = RL_SetSubtitlesOnlyEnabled(only);
                if (!changed)
                    Log("[Translation] Could not save translation mode.\n");
            }
        }

        // Cancel never reaches this call. Language previews are committed
        // only by the game. A mode edit reloads the same logical language.
        game.decide(menu);
        if (changed && !Field<uint8_t>(menu, 0xC8))
        {
            Field<int>(menu, 0x110) = selected;
            Field<uint8_t>(menu, 0xC8) = 1;
        }
    }

    // V Framework already hooks the function entries for controls and sound.
    // Replace only these six direct calls inside the native menu. Forwarding to
    // the original entry addresses preserves either plugin's installation order.
    struct Site { uintptr_t address, target; };
    struct Build
    {
        Site open, help, initValue, changedValue, input, apply;
        Site buildMenu;
        uintptr_t format;
    };

    // TPP 1.0.15.4. Verified against mgsvtpp154, mgsvtpp_jpn154 and mgsvtppJpn.
    constexpr Build kEnglish = {
        { 0x140894748, 0x140895180 }, { 0x14089326D, 0x140890D20 },
        { 0x1408929D2, 0x14088EFE0 }, { 0x14089338C, 0x14088EFE0 },
        { 0x1408967A3, 0x1408932F0 }, { 0x140892D85, 0x140893850 },
        { 0x1408966A1, 0x1408941F0 }, 0x140016F40
    };
    constexpr Build kJapanese = {
        { 0x140894688, 0x1408950C0 }, { 0x1408931AD, 0x140890C60 },
        { 0x140892912, 0x14088EF20 }, { 0x1408932CC, 0x14088EF20 },
        { 0x1408966D3, 0x140893230 }, { 0x140892CC5, 0x140893790 },
        { 0x1408965D1, 0x140894130 }, 0x140016F50
    };

    struct Call
    {
        uint8_t* site;
        uint8_t original[5];
        uint8_t replacement[5];
    };
    Call calls[6]{};
    uint8_t* relays = nullptr;
    constexpr size_t kRelaySize = 32;
    constexpr size_t kRelayBytes = _countof(calls) * kRelaySize;

    uint8_t* Address(HMODULE module, uintptr_t preferred)
    {
        return reinterpret_cast<uint8_t*>(module) + (preferred - 0x140000000ull);
    }

    bool MatchesCall(HMODULE module, Site call)
    {
        int32_t displacement = 0;
        auto* site = Address(module, call.address);
        std::memcpy(&displacement, site + 1, sizeof(displacement));
        return site[0] == 0xE8 && site + 5 + displacement == Address(module, call.target);
    }

    bool Verify(HMODULE module, const Build& build)
    {
        // MOV EAX,[RBP+RSI*4+C0] / MOV RDX,RBX / MOV RCX,R14 / MOV [RBX],EAX
        constexpr uint8_t frame[] = { 0x8B,0x84,0xB5,0xC0,0,0,0,0x48,0x8B,0xD3,0x49,0x8B,0xCE,0x89,0x03 };
        constexpr uint8_t format[] = { 0x4C,0x8B,0xDC,0x49,0x89,0x53,0x10,0x4D,0x89,0x43,0x18 };
        __try
        {
            return MatchesCall(module, build.open) && MatchesCall(module, build.help)
                && MatchesCall(module, build.initValue) && MatchesCall(module, build.changedValue)
                && MatchesCall(module, build.input) && MatchesCall(module, build.apply)
                && MatchesCall(module, build.buildMenu)
                && !std::memcmp(Address(module, build.open.address) - sizeof(frame), frame, sizeof(frame))
                && !std::memcmp(Address(module, build.format), format, sizeof(format));
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }
    }

    uint8_t* AllocateRelays(uintptr_t site)
    {
        SYSTEM_INFO info{};
        GetSystemInfo(&info);
        const uintptr_t step = info.dwAllocationGranularity;
        const uintptr_t start = site & ~(step - 1);
        for (uintptr_t distance = step; distance < 0x7FFF0000; distance += step)
        {
            for (uintptr_t address : { start - distance, start + distance })
            {
                MEMORY_BASIC_INFORMATION region{};
                if (VirtualQuery(reinterpret_cast<void*>(address), &region, sizeof(region))
                    && region.State == MEM_FREE && region.RegionSize >= kRelayBytes)
                {
                    auto* memory = VirtualAlloc(reinterpret_cast<void*>(address), kRelayBytes,
                                               MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                    if (memory)
                        return static_cast<uint8_t*>(memory);
                }
            }
        }
        return nullptr;
    }

    bool Prepare(size_t index, uint8_t* site, uintptr_t handler)
    {
        uint8_t* code = relays + kRelaySize * index;
        const int64_t displacement = reinterpret_cast<int64_t>(code) - reinterpret_cast<int64_t>(site + 5);
        if (displacement < INT32_MIN || displacement > INT32_MAX)
            return false;
        auto& call = calls[index];
        call.site = site;
        std::memcpy(call.original, site, 5);
        call.replacement[0] = 0xE8;
        const auto rel32 = static_cast<int32_t>(displacement);
        std::memcpy(call.replacement + 1, &rel32, sizeof(rel32));
        if (index == 0)
        {
            // Give OpenRow the filtered array as its third argument without
            // changing the native calling stack. Both executables use [RBP+C0].
            constexpr uint8_t list[] = { 0x4C,0x8D,0x85,0xC0,0,0,0 };
            std::memcpy(code, list, sizeof(list));
            code += sizeof(list);
        }
        constexpr uint8_t jump[] = { 0xFF,0x25,0,0,0,0 }; // jmp qword ptr [rip]
        std::memcpy(code, jump, sizeof(jump));
        std::memcpy(code + sizeof(jump), &handler, sizeof(handler));
        return true;
    }

    bool WriteCall(uint8_t* site, const uint8_t* bytes)
    {
        DWORD old = 0;
        if (!VirtualProtect(site, 5, PAGE_EXECUTE_READWRITE, &old))
            return false;
        std::memcpy(site, bytes, 5);
        VirtualProtect(site, 5, old, &old);
        FlushInstructionCache(GetCurrentProcess(), site, 5);
        return true;
    }
}

void RemoveSubtitleDisplayOption()
{
    if (!relays)
        return;
    bool restored = true;
    for (auto& call : calls)
    {
        if (call.site && !std::memcmp(call.site, call.replacement, 5) && !WriteCall(call.site, call.original))
            restored = false;
        else
            call = {};
    }
    if (!restored)
    {
        Log("[Translation] Could not restore a menu call. Keeping its relay allocated.\n");
        return;
    }
    VirtualFree(relays, 0, MEM_RELEASE);
    relays = nullptr;
    game = {};
    AcquireSRWLockExclusive(&choiceLock);
    choice = {};
    ReleaseSRWLockExclusive(&choiceLock);
}

bool InstallSubtitleDisplayOption(HMODULE hGame)
{
    if (relays)
        return true;
    const Build* b = gGameBuild == GameBuild::English ? &kEnglish :
                     gGameBuild == GameBuild::Japanese ? &kJapanese : nullptr;
    if (!b || !hGame || !Verify(hGame, *b))
    {
        Log("[Translation] Unexpected native menu code. Leaving Display settings unchanged.\n");
        return false;
    }

    relays = AllocateRelays(reinterpret_cast<uintptr_t>(Address(hGame, b->open.address)));
    if (!relays)
        return false;
    game = { reinterpret_cast<SetListMenu>(Address(hGame, b->open.target)),
             reinterpret_cast<GetListInfoText>(Address(hGame, b->help.target)),
             reinterpret_cast<DisplayValue>(Address(hGame, b->initValue.target)),
             reinterpret_cast<MenuCall>(Address(hGame, b->apply.target)),
             reinterpret_cast<ChangeRowValue>(Address(hGame, b->input.target)),
             reinterpret_cast<Format>(Address(hGame, b->format)) };

    DWORD old = 0;
    if (!Prepare(0, Address(hGame, b->open.address), reinterpret_cast<uintptr_t>(OpenRow))
        || !Prepare(1, Address(hGame, b->help.address), reinterpret_cast<uintptr_t>(RowHelp))
        || !Prepare(2, Address(hGame, b->initValue.address), reinterpret_cast<uintptr_t>(ShowValue))
        || !Prepare(3, Address(hGame, b->changedValue.address), reinterpret_cast<uintptr_t>(ChangedValue))
        || !Prepare(4, Address(hGame, b->input.address), reinterpret_cast<uintptr_t>(ChangeValue))
        || !Prepare(5, Address(hGame, b->apply.address), reinterpret_cast<uintptr_t>(Apply))
        || !VirtualProtect(relays, kRelayBytes, PAGE_EXECUTE_READ, &old)
        || !FlushInstructionCache(GetCurrentProcess(), relays, kRelayBytes))
    {
        RemoveSubtitleDisplayOption();
        return false;
    }
    // Publish the row builder last, after its handlers are ready.
    for (size_t i = _countof(calls); i > 0; --i)
    {
        const auto& call = calls[i - 1];
        if (std::memcmp(call.site, call.original, 5) || !WriteCall(call.site, call.replacement))
        {
            RemoveSubtitleDisplayOption();
            return false;
        }
    }
    Log("[Translation] Installed native Display setting.\n");
    return true;
}
