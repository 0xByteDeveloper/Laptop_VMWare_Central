// ============================================================================
//  vmxgate — core/vg_phys.cpp
//  Erişim zincirinin 6. adımı: ReadProcessMemory / WriteProcessMemory ile
//  konuğun FİZİKSEL belleğini okuma/yazma. Konuğa tek bir bayt kurulmaz.
// ============================================================================
#include "vg_internal.hpp"

int VgReadPhys(uint64_t gpa, void* buffer, uint32_t length)
{
    if (!g_vg.initialized) return g_vg.lastError = VG_ERR_NOT_INIT;
    if (!buffer || length == 0) return g_vg.lastError = VG_ERR_INVALID_PARAM;

    // ---- .vmem dosya modu: GPA = dosya ofseti ------------------------------
    if (g_vg.hVmem) {
        if (gpa >= g_vg.guestRamSize || gpa + length > g_vg.guestRamSize)
            return g_vg.lastError = VG_ERR_READ_FAILED;
        LARGE_INTEGER off; off.QuadPart = (LONGLONG)gpa;
        if (!SetFilePointerEx(g_vg.hVmem, off, NULL, FILE_BEGIN))
            return g_vg.lastError = VG_ERR_READ_FAILED;
        DWORD nrd = 0;
        if (!ReadFile(g_vg.hVmem, buffer, length, &nrd, NULL) || nrd != length)
            return g_vg.lastError = VG_ERR_READ_FAILED;
        return VG_OK;
    }

    uint8_t* dst = (uint8_t*)buffer;
    uint32_t done = 0;

    while (done < length) {
        uint64_t va = 0;
        if (!VgGpaToHostVa(gpa + done, &va)) {
            VGWRN("PHYS", "GPA 0x%llX eslemiyor (delik/bos bolge?) — okuma yarida kesildi",
                  gpa + done);
            return g_vg.lastError = VG_ERR_READ_FAILED;
        }

        // Bu eşleme aralığında kalan maksimum parça
        uint32_t remain = length - done;
        for (uint32_t i = 0; i < g_vg.rangeCount; i++) {
            const VgGpaRange& r = g_vg.ranges[i];
            uint64_t g = gpa + done;
            if (g >= r.gpaStart && g < r.gpaEnd) {
                uint64_t span = r.gpaEnd - g;
                if (span < remain) remain = (uint32_t)span;
                break;
            }
        }

        SIZE_T nread = 0;
        BOOL ok = ReadProcessMemory(g_vg.hVmx, (LPCVOID)va, dst + done, remain, &nread);
        VGTRC("PHYS", "RPM  GPA=0x%llX HVA=0x%llX len=%u -> ok=%d okunan=%lu",
              gpa + done, va, remain, (int)ok, (unsigned long)nread);
        if (!ok || nread == 0) {
            VGERR("PHYS", "ReadProcessMemory basarisiz: GPA=0x%llX HVA=0x%llX gle=%lu",
                  gpa + done, va, GetLastError());
            return g_vg.lastError = VG_ERR_READ_FAILED;
        }
        done += (uint32_t)nread;
    }
    return VG_OK;
}

int VgWritePhys(uint64_t gpa, const void* buffer, uint32_t length)
{
    if (!g_vg.initialized) return g_vg.lastError = VG_ERR_NOT_INIT;
    if (g_vg.readOnly) {
        VGERR("PHYS", "Salt-okunur modda acildi (--readonly) — yazma reddedildi");
        return g_vg.lastError = VG_ERR_WRITE_FAILED;
    }
    if (!buffer || length == 0) return g_vg.lastError = VG_ERR_INVALID_PARAM;

    // ---- .vmem dosya modu: GPA = dosya ofseti ------------------------------
    if (g_vg.hVmem) {
        if (gpa >= g_vg.guestRamSize || gpa + length > g_vg.guestRamSize)
            return g_vg.lastError = VG_ERR_WRITE_FAILED;
        LARGE_INTEGER off; off.QuadPart = (LONGLONG)gpa;
        if (!SetFilePointerEx(g_vg.hVmem, off, NULL, FILE_BEGIN))
            return g_vg.lastError = VG_ERR_WRITE_FAILED;
        DWORD nwr = 0;
        if (!WriteFile(g_vg.hVmem, buffer, length, &nwr, NULL) || nwr != length)
            return g_vg.lastError = VG_ERR_WRITE_FAILED;
        return VG_OK;
    }

    const uint8_t* src = (const uint8_t*)buffer;
    uint32_t done = 0;

    while (done < length) {
        uint64_t va = 0;
        if (!VgGpaToHostVa(gpa + done, &va)) {
            VGWRN("PHYS", "GPA 0x%llX eslemiyor — yazma yarida kesildi", gpa + done);
            return g_vg.lastError = VG_ERR_WRITE_FAILED;
        }

        uint32_t remain = length - done;
        for (uint32_t i = 0; i < g_vg.rangeCount; i++) {
            const VgGpaRange& r = g_vg.ranges[i];
            uint64_t g = gpa + done;
            if (g >= r.gpaStart && g < r.gpaEnd) {
                uint64_t span = r.gpaEnd - g;
                if (span < remain) remain = (uint32_t)span;
                break;
            }
        }

        SIZE_T nwritten = 0;
        BOOL ok = WriteProcessMemory(g_vg.hVmx, (LPVOID)va, src + done, remain, &nwritten);
        VGTRC("PHYS", "WPM  GPA=0x%llX HVA=0x%llX len=%u -> ok=%d yazilan=%lu",
              gpa + done, va, remain, (int)ok, (unsigned long)nwritten);
        if (!ok || nwritten == 0) {
            VGERR("PHYS", "WriteProcessMemory basarisiz: GPA=0x%llX HVA=0x%llX gle=%lu",
                  gpa + done, va, GetLastError());
            return g_vg.lastError = VG_ERR_WRITE_FAILED;
        }
        done += (uint32_t)nwritten;
    }
    return VG_OK;
}

bool VgReadPhys64(uint64_t gpa, uint64_t* v)
{
    return VgReadPhys(gpa, v, 8) == VG_OK;
}
bool VgReadPhys32(uint64_t gpa, uint32_t* v)
{
    return VgReadPhys(gpa, v, 4) == VG_OK;
}
