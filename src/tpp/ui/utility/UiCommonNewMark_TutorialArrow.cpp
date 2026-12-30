#include "pch.h"
#include <Windows.h>
#include <cstdint>
#include <cstring>
#include "MinHook.h"
#include "log.h"
#include "AddressSet.h"

void SetLayoutTutorialArrow(uint8_t* node, bool tutorial);

namespace
{
    using DisplayOn_t = void(__fastcall*)(uint8_t* self);

    constexpr uintptr_t IDA_IMAGE_BASE = 0x140000000ull;
    constexpr uint8_t NOTICE_TUTORIAL = 2;
    constexpr size_t OFF_ARROW = 0x18;
    constexpr size_t OFF_SHADOW = 0x20;
    constexpr size_t NODE_NAME = 0x6C;
    constexpr size_t NODE_TYPE = 0x72;
    constexpr uint8_t TYPE_MESH = 2;
    const uint8_t kPrologue[] = {
        0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57, 0x48, 0x83, 0xEC, 0x30,
        0x48, 0x8B, 0x41, 0x08, 0x40, 0x32, 0xED, 0x48, 0x8B, 0xF9, 0x48, 0x8B, 0x70, 0x20,
        0x0F, 0xB6, 0x01, 0xA8, 0x02,
    };

    DisplayOn_t oDisplayOn = nullptr;
    void* gTarget = nullptr;

    bool ReadNotice(uint8_t* self, uint8_t*& arrow, uint8_t*& shadow, bool& tutorial)
    {
        if (!self)
            return false;
        __try
        {
            arrow = *reinterpret_cast<uint8_t**>(self + OFF_ARROW);
            shadow = *reinterpret_cast<uint8_t**>(self + OFF_SHADOW);
            // DisplayOn gives the tutorial flag priority over every other flag
            // and selects atlas U=0.75 on these two centered mesh layers.
            tutorial = (self[0] & NOTICE_TUTORIAL) != 0;
            return arrow && shadow && arrow[NODE_TYPE] == TYPE_MESH && shadow[NODE_TYPE] == TYPE_MESH &&
                   *reinterpret_cast<const uint32_t*>(arrow + NODE_NAME) == 0x2E2287B9 &&
                   *reinterpret_cast<const uint32_t*>(shadow + NODE_NAME) == 0xD8426E9C;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }
    }

    void __fastcall hkDisplayOn(uint8_t* self)
    {
        oDisplayOn(self);
        uint8_t* arrow = nullptr;
        uint8_t* shadow = nullptr;
        bool tutorial = false;
        if (ReadNotice(self, arrow, shadow, tutorial))
        {
            SetLayoutTutorialArrow(arrow, tutorial);
            SetLayoutTutorialArrow(shadow, tutorial);
        }
    }

    bool CodeMatches(const void* target)
    {
        __try
        {
            return std::memcmp(target, kPrologue, sizeof(kPrologue)) == 0;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }
    }
}

bool InstallTutorialArrowDirectionHook(HMODULE hGame)
{
    if (!hGame || !gAddr.UiCommonNewMark_DisplayOn)
        return false;
    void* target = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(hGame) +
                                          (gAddr.UiCommonNewMark_DisplayOn - IDA_IMAGE_BASE));
    if (!CodeMatches(target))
    {
        Log("[UiCommonNewMark] DisplayOn prologue mismatch at %p - tutorial arrow keeps its stock direction.\n", target);
        return false;
    }
    if (MH_CreateHook(target, reinterpret_cast<void*>(&hkDisplayOn), reinterpret_cast<void**>(&oDisplayOn)) != MH_OK)
        return false;
    if (MH_EnableHook(target) != MH_OK)
    {
        MH_RemoveHook(target);
        oDisplayOn = nullptr;
        return false;
    }
    gTarget = target;
    Log("[UiCommonNewMark] Tutorial arrow faces the icon in right-to-left menus (hooked at %p).\n", target);
    return true;
}

void RemoveTutorialArrowDirectionHook()
{
    if (gTarget)
    {
        MH_DisableHook(gTarget);
        MH_RemoveHook(gTarget);
        gTarget = nullptr;
    }
    oDisplayOn = nullptr;
}
