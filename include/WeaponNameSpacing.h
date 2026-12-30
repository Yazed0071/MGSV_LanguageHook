#pragma once

#include <cstdint>
#include "LanguageProfile.h"

namespace WeaponNameSpacing
{
    inline bool& Active()
    {
        static thread_local bool active = false;
        return active;
    }

    class Scope
    {
    public:
        explicit Scope(const uint8_t* node) : previous_(Active())
        {
            // UI_hud_eqp_body title with the cmn-hud-art-S palette.
            Active() = node && *reinterpret_cast<const uint32_t*>(node + 0x6C) == 0x4FB62AA0 &&
                     *reinterpret_cast<const uint32_t*>(node + 0x9C) == 0xC2D4C03B && RL_UsesArabicScript();
        }

        ~Scope() { Active() = previous_; }
        Scope(const Scope&) = delete;
        Scope& operator=(const Scope&) = delete;

    private:
        bool previous_;
    };
}
