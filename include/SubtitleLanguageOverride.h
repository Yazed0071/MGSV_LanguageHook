#pragma once

#include <Windows.h>
#include <cstdint>

bool InstallSubtitleLanguageOverride(HMODULE game);
void RemoveSubtitleLanguageOverride();

bool RL_SubtitleLanguageOptionAvailable(int pendingLanguageId = -1);
int RL_SelectedSubtitleLanguage();
bool RL_SubtitlesOnlyEnabled();
bool RL_SetSubtitlesOnlyEnabled(bool enabled);
bool RL_SelectedSubtitleFontReady();
bool RL_IsRoutedSubtitleNode(const void* node);
void RL_RestoreInactiveSubtitleNodeFont(void* node);

bool RL_UsesArabicSubtitleLayout();
bool RL_ArabicSubtitleFontReady();
bool RL_IsArabicSubtitleFont(uint32_t fontId);
bool RL_IsArabicSubtitleNode(const void* node);
bool RL_IsArabicSubtitleCacheGlyph(uint32_t cacheKey, const void* atlas = nullptr);

class ArabicSubtitleCaptionStyleScope
{
public:
    explicit ArabicSubtitleCaptionStyleScope(void* node);
    ~ArabicSubtitleCaptionStyleScope();
    ArabicSubtitleCaptionStyleScope(const ArabicSubtitleCaptionStyleScope&) = delete;
    ArabicSubtitleCaptionStyleScope& operator=(const ArabicSubtitleCaptionStyleScope&) = delete;

private:
    void* node_ = nullptr;
    const void* previousOverride_ = nullptr;
    const void* previousGroup_ = nullptr;
    const void* previousRubyGroup_ = nullptr;
    const void* appliedGroup_ = nullptr;
    const void* appliedRubyGroup_ = nullptr;
    uint32_t originalFontSlot_ = 0;
    uint32_t appliedFontSlot_ = 0;
    alignas(16) unsigned char dialogueBase_[0x30]{};
    alignas(16) unsigned char dialogueRuby_[0x30]{};
};

bool RL_IsInArabicSubtitleGlyphScope();

class ArabicSubtitleGlyphScope
{
public:
    explicit ArabicSubtitleGlyphScope(bool enable);
    ~ArabicSubtitleGlyphScope();
    ArabicSubtitleGlyphScope(const ArabicSubtitleGlyphScope&) = delete;
    ArabicSubtitleGlyphScope& operator=(const ArabicSubtitleGlyphScope&) = delete;

private:
    bool enabled_;
};
