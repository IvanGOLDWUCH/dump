// ============================================================================
// elf_module_resolver.hpp
//
// Полная реконструкция реверс-инжинирингового модуля из диалога.
// Восстановлено из декомпилированных функций (IDA Pro / Hex-Rays, ARM64):
//
//   sub_C8CE0  -> ResolveSymbolInModule()      резолв символа по имени через
//                                               .gnu.hash / .hash
//   sub_C8F78  -> ModuleInfoCache::ParseModule() парсинг PT_DYNAMIC модуля,
//                                               кеш по адресу базы модуля
//   sub_C81BC  -> FindLoadedModule()           публичная точка входа поиска
//                                               модуля по подстроке имени
//   sub_C835C  -> DlIteratePhdrCallback()      колбэк dl_iterate_phdr,
//                                               матчинг по dlpi_name / SONAME
//   sub_C85B8  -> FindModuleViaProcMaps()      fallback поиска модуля через
//                                               ручной парсинг /proc/self/maps
//   sub_C9EE8  -> ReadFdToString()             чтение fd целиком в std::string
//   sub_777F0, sub_6D81C, sub_61F6C,
//   sub_5E3C4, sub_2E9DB0            -> внутренние методы std::__1::basic_string
//                                        (libc++ ABI): substr / operator= /
//                                        assign / __grow_by / free.
//                                        Не переизобретались вручную —
//                                        заменены на std::string, т.к. это
//                                        буквально то, во что декомпилятор
//                                        развернул стандартную библиотеку.
//
// ВАЖНО (честная оценка полноты реконструкции — см. переписку):
//   * Логика резолва символов (.gnu.hash/.hash), парсинг ELF PT_DYNAMIC,
//     dl_iterate_phdr-матчинг и ручной парсинг /proc/self/maps — восстановлены
//     с высокой уверенностью, теги DT_*/PT_* подтверждены буквальными
//     литералами в исходном псевдокоде.
//   * Кастомный аллокатор/хешмап кеша модулей (sub_2E9D48, sub_CA084,
//     sub_2C3048, глобалы stru_45DC7C / xmmword_45DCA8) заменены на
//     std::unordered_map + std::mutex — функционально эквивалентно,
//     но не байт-в-байт.
//   * sub_C9FC0 (append) и sub_5E718 (reserve) в коде не встречались напрямую,
//     их поведение выведено по сигнатуре вызова и по семантике libc++.
//   * Оригинальное поле a2[4] в sub_C81BC / sub_C85B8 — это АБСОЛЮТНЫЙ адрес
//     конца последнего сегмента модуля, а не размер (size = end - base
//     нужно считать отдельно, если требуется).
// ============================================================================

#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <mutex>
#include <unordered_map>

#include <link.h>      // struct dl_phdr_info, dl_iterate_phdr, ElfW()
#include <unistd.h>    // read(), close()
#include <fcntl.h>     // open()
#include <cstdio>      // sscanf

namespace elf_resolver {

// ============================================================================
// 1. ELF64 структуры и константы (подтверждены буквальными литералами
//    4 / 5 / 6 / 0x6ffffef5 / 1 / 2 / 14 в декомпилированном коде)
// ============================================================================

#pragma pack(push, 1)
struct Elf64_Sym {
    uint32_t st_name;
    uint8_t  st_info;
    uint8_t  st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
};
#pragma pack(pop)
static_assert(sizeof(Elf64_Sym) == 24, "Elf64_Sym size mismatch");

constexpr uint32_t PT_LOAD_    = 1;
constexpr uint32_t PT_DYNAMIC_ = 2;

constexpr int64_t DT_NULL_     = 0;
constexpr int64_t DT_HASH_     = 4;            // SysV .hash
constexpr int64_t DT_STRTAB_   = 5;
constexpr int64_t DT_SYMTAB_   = 6;
constexpr int64_t DT_SONAME_   = 14;
constexpr int64_t DT_GNU_HASH_ = 0x6ffffef5;   // 1879047925, .gnu.hash

// ============================================================================
// 2. Хеш-функции символов (sub_C8CE0 внутренние алгоритмы)
// ============================================================================

// djb2-подобный хеш, используется .gnu.hash
inline uint32_t GnuHash(const char* name) {
    uint32_t h = 5381;
    while (uint8_t c = *reinterpret_cast<const unsigned char*>(name++))
        h = h * 33 + c;
    return h;
}

// Классический elf_hash (PJW hash), используется .hash (SysV)
inline uint32_t ElfHash(const char* name) {
    uint32_t h = 0;
    while (uint8_t c = *reinterpret_cast<const unsigned char*>(name++)) {
        h = (h << 4) + c;
        uint32_t g = h & 0xF0000000u;
        if (g) h ^= g >> 24;
        h &= ~g;
    }
    return h;
}

// ============================================================================
// 3. Инфо о модуле — то, что заполняет и кеширует sub_C8F78
// ============================================================================

struct ModuleSymInfo {
    bool valid = false;

    uint64_t symtab    = 0; // DT_SYMTAB + load_bias
    uint64_t strtab    = 0; // DT_STRTAB + load_bias
    uint64_t load_bias = 0;

    // SysV .hash (DT_HASH)
    uint32_t* sysv_bucket  = nullptr;
    uint32_t* sysv_chain   = nullptr;
    uint32_t  sysv_nbucket = 0;
    uint32_t  sysv_nchain  = 0;

    // GNU .gnu.hash (DT_GNU_HASH)
    uint64_t  gnu_hash_base = 0;
    uint64_t* bloom         = nullptr;
    uint32_t* gnu_buckets   = nullptr;
    uint32_t* gnu_chain     = nullptr;
    uint32_t  gnu_nbucket   = 0;
    uint32_t  gnu_symoffset = 0;
    uint32_t  bloom_size    = 0; // maskwords, степень двойки
    uint32_t  bloom_shift   = 0;
};

// ============================================================================
// 4. Кеш по адресу модуля (эквивалент sub_C8F78 + глобальной хешмапы
//    xmmword_45DCA8 / stru_45DC7C). Оригинальный кастомный аллокатор и
//    resize-логика заменены на unordered_map+mutex (см. примечание вверху).
// ============================================================================

class ModuleInfoCache {
public:
    static ModuleInfoCache& Instance() {
        static ModuleInfoCache instance;
        return instance;
    }

    bool Get(uint64_t moduleBase, ModuleSymInfo& out) {
        if (!moduleBase) return false;

        {
            std::lock_guard<std::mutex> lock(mutex_);
            auto it = cache_.find(moduleBase);
            if (it != cache_.end()) {
                out = it->second;
                return out.valid;
            }
        }

        ModuleSymInfo info = ParseModule(moduleBase);

        std::lock_guard<std::mutex> lock(mutex_);
        cache_[moduleBase] = info;
        out = info;
        return info.valid;
    }

private:
    // Эквивалент основного тела sub_C8F78 (ветка "модуль не в кеше"):
    // разбор ELF-заголовка, PT_LOAD/PT_DYNAMIC, обход Elf64_Dyn.
    ModuleSymInfo ParseModule(uint64_t base) {
        ModuleSymInfo info{};

        const auto* magic = reinterpret_cast<const uint8_t*>(base);
        if (magic[0] != 0x7F || magic[1] != 'E' || magic[2] != 'L' || magic[3] != 'F')
            return info;

        const auto* e_phoff  = reinterpret_cast<const uint64_t*>(base + 32);
        const auto* e_phnum  = reinterpret_cast<const uint16_t*>(base + 56);
        if (*e_phnum == 0)
            return info;

        const auto* phdrs = reinterpret_cast<const ElfW(Phdr)*>(base + *e_phoff);

        // PT_LOAD с p_offset == 0 -> вычисляем load_bias
        const ElfW(Phdr)* loadSeg = nullptr;
        for (uint16_t i = 0; i < *e_phnum; ++i) {
            if (phdrs[i].p_type == PT_LOAD_ && phdrs[i].p_offset == 0) {
                loadSeg = &phdrs[i];
                break;
            }
        }
        if (!loadSeg) return info;

        const uint64_t loadBias = base - loadSeg->p_vaddr;

        // PT_DYNAMIC
        const ElfW(Phdr)* dynSeg = nullptr;
        for (uint16_t i = 0; i < *e_phnum; ++i) {
            if (phdrs[i].p_type == PT_DYNAMIC_) {
                dynSeg = &phdrs[i];
                break;
            }
        }
        if (!dynSeg) return info;

        const uint64_t dynAddr = dynSeg->p_vaddr + loadBias;
        if (!dynAddr) return info;

        uint64_t rawSymtab = 0, rawStrtab = 0, rawSysvHash = 0, rawGnuHash = 0;

        auto* dyn = reinterpret_cast<const ElfW(Dyn)*>(dynAddr);
        for (; dyn->d_tag != DT_NULL_; ++dyn) {
            switch (dyn->d_tag) {
                case DT_HASH_:     rawSysvHash = dyn->d_un.d_val + loadBias; break;
                case DT_STRTAB_:   rawStrtab   = dyn->d_un.d_val + loadBias; break;
                case DT_SYMTAB_:   rawSymtab   = dyn->d_un.d_val + loadBias; break;
                case DT_GNU_HASH_: rawGnuHash  = dyn->d_un.d_val + loadBias; break;
                default: break;
            }
        }

        if (!rawStrtab || !rawSymtab)
            return info; // обязательны для обеих схем

        info.symtab    = rawSymtab;
        info.strtab    = rawStrtab;
        info.load_bias = loadBias;

        // ---- SysV .hash ----
        if (rawSysvHash) {
            auto* h = reinterpret_cast<const uint32_t*>(rawSysvHash);
            uint32_t nbucket = h[0];
            uint32_t nchain  = h[1];
            if (nbucket && nchain) {
                info.sysv_bucket  = const_cast<uint32_t*>(h + 2);
                info.sysv_chain   = const_cast<uint32_t*>(h + 2 + nbucket);
                info.sysv_nbucket = nbucket;
                info.sysv_nchain  = nchain;
            }
        }

        // ---- GNU .gnu.hash ----
        if (rawGnuHash) {
            auto* g = reinterpret_cast<const uint32_t*>(rawGnuHash);
            uint32_t nbuckets   = g[0];
            uint32_t symoffset  = g[1];
            uint32_t bloomSize  = g[2];
            uint32_t bloomShift = g[3];

            if (nbuckets && bloomSize) {
                const auto* bloom   = reinterpret_cast<const uint64_t*>(rawGnuHash + 16);
                const auto* buckets = reinterpret_cast<const uint32_t*>(rawGnuHash + 16 + 8ull * bloomSize);
                const auto* chain   = buckets + nbuckets;

                info.gnu_hash_base = rawGnuHash;
                info.bloom         = const_cast<uint64_t*>(bloom);
                info.gnu_buckets   = const_cast<uint32_t*>(buckets);
                info.gnu_chain     = const_cast<uint32_t*>(chain);
                info.gnu_nbucket   = nbuckets;
                info.gnu_symoffset = symoffset;
                info.bloom_size    = bloomSize;
                info.bloom_shift   = bloomShift;
            }
        }

        info.valid = true;
        return info;
    }

    std::mutex mutex_;
    std::unordered_map<uint64_t, ModuleSymInfo> cache_;
};

// ============================================================================
// 5. Резолв символа по имени — эквивалент sub_C8CE0.
//    a1  — указатель на переменную, хранящую адрес модуля (*a1 = база модуля)
//    name — искомое имя символа (точное совпадение, strcmp)
//    Возвращает абсолютный адрес символа, либо 0, если не найден.
//
//    Пример из проекта: ResolveSymbolInModule(&v246, "get_")
// ============================================================================

inline uint64_t ResolveSymbolInModule(const uint64_t* a1, const char* name) {
    if (!name || !a1 || !*a1)
        return 0;

    ModuleSymInfo info;
    if (!ModuleInfoCache::Instance().Get(*a1, info))
        return 0;

    auto* symtab = reinterpret_cast<const Elf64_Sym*>(info.symtab);
    const char* strtab = reinterpret_cast<const char*>(info.strtab);

    // ---------- Основной путь: GNU hash ----------
    if (info.gnu_hash_base && info.bloom && info.gnu_buckets && info.gnu_chain) {
        uint32_t hash = GnuHash(name);

        uint64_t word = info.bloom[(info.bloom_size - 1) & (hash >> 6)];
        // NB: "hash & 63" вместо "hash" напрямую — исправление UB relative
        // to оригинального ARM64 LSL (аппаратно берёт hash mod 64), см.
        // обсуждение в диалоге.
        uint64_t mask = (1ull << (hash >> info.bloom_shift)) | (1ull << (hash & 63));

        if ((word & mask) == mask) {
            uint32_t symIndex = info.gnu_buckets[hash % info.gnu_nbucket];

            if (symIndex >= info.gnu_symoffset) {
                uint32_t targetHash = hash | 1;
                while (true) {
                    uint32_t chainHash = info.gnu_chain[symIndex - info.gnu_symoffset];

                    if ((chainHash | 1) == targetHash) {
                        const Elf64_Sym& sym = symtab[symIndex];
                        if (sym.st_shndx != 0 && sym.st_value != 0) {
                            const char* symName = strtab + sym.st_name;
                            if (std::strcmp(symName, name) == 0)
                                return info.load_bias + sym.st_value;
                        }
                    }

                    if (chainHash & 1) break; // конец цепочки
                    ++symIndex;
                }
            }
        }
    }

    // ---------- Фолбэк: классический SysV .hash ----------
    if (!info.sysv_bucket || !info.sysv_chain || !info.sysv_nbucket || !info.sysv_nchain)
        return 0;

    uint32_t hash2 = ElfHash(name);
    uint32_t symIndex = info.sysv_bucket[hash2 % info.sysv_nbucket];

    while (symIndex != 0 && symIndex < info.sysv_nchain) {
        const Elf64_Sym& sym = symtab[symIndex];
        if (sym.st_shndx != 0 && sym.st_value != 0) {
            const char* symName = strtab + sym.st_name;
            if (std::strcmp(symName, name) == 0)
                return info.load_bias + sym.st_value;
        }
        symIndex = info.sysv_chain[symIndex];
    }

    return 0;
}

// ============================================================================
// 6. Поиск загруженного модуля по подстроке имени — sub_C81BC / sub_C835C.
//    Основной путь: dl_iterate_phdr, матчинг по dlpi_name/basename,
//    fallback — по DT_SONAME из .dynamic самого модуля.
// ============================================================================

struct ModuleLookupResult {
    uint64_t    base = 0;   // dlpi_addr найденного модуля (0, если не найден)
    std::string path;       // путь/имя, под которым модуль был опознан
    uint64_t    end  = 0;   // максимальный конец диапазона среди PT_LOAD/maps
                             // (это АБСОЛЮТНЫЙ адрес конца, не размер!)
};

namespace detail {

struct MatchCtx {
    const char* query;
    uint64_t    matched_base = 0;
    std::string matched_path;
    uint64_t    matched_end  = 0;
};

// Эквивалент sub_C835C — колбэк dl_iterate_phdr.
inline int DlIteratePhdrCallback(struct dl_phdr_info* info, size_t /*size*/, void* rawCtx) {
    auto* ctx = static_cast<MatchCtx*>(rawCtx);
    if (!info || !ctx) return 0;
    if (!ctx->matched_path.empty() || ctx->matched_base) return 0; // уже нашли

    const char* fullPath = (info->dlpi_name && *info->dlpi_name) ? info->dlpi_name : "";
    const char* slash     = fullPath[0] ? strrchr(fullPath, '/') : nullptr;
    const char* baseName  = slash ? slash + 1 : fullPath;

    if (!info->dlpi_phdr || info->dlpi_phnum == 0)
        return 0;

    uint64_t dynSectionAddr = 0;
    uint64_t moduleLo = static_cast<uint64_t>(-1);
    uint64_t moduleHi = 0;

    for (int i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr)& ph = info->dlpi_phdr[i];
        if (ph.p_type == PT_DYNAMIC_) {
            dynSectionAddr = ph.p_vaddr + info->dlpi_addr;
        } else if (ph.p_type == PT_LOAD_) {
            uint64_t lo = ph.p_vaddr + info->dlpi_addr;
            uint64_t hi = lo + ph.p_memsz;
            if (lo < moduleLo) moduleLo = lo;
            if (hi > moduleHi) moduleHi = hi;
        }
    }

    const char* query = ctx->query;

    // --- Прямое совпадение по полному пути или по basename ---
    bool directMatch =
        (query && *query && fullPath[0] && strstr(fullPath, query)) ||
        (query && *query && baseName[0] && strstr(baseName, query));

    if (directMatch) {
        ctx->matched_base = info->dlpi_addr;
        ctx->matched_end  = moduleHi;
        ctx->matched_path = fullPath;
        return 1; // остановить обход
    }

    if (!dynSectionAddr)
        return 0;

    // --- Фолбэк: ищем DT_SONAME через DT_STRTAB ---
    const auto* dyn = reinterpret_cast<const ElfW(Dyn)*>(dynSectionAddr);
    uint64_t strtabAddr = 0;
    uint32_t sonameOff  = 0;
    bool haveSoname = false;

    for (; dyn->d_tag != DT_NULL_; ++dyn) {
        if (dyn->d_tag == DT_STRTAB_) {
            uint64_t raw = dyn->d_un.d_val;
            strtabAddr = (raw >= moduleLo && raw < moduleHi) ? raw : raw + info->dlpi_addr;
        } else if (dyn->d_tag == DT_SONAME_) {
            sonameOff = static_cast<uint32_t>(dyn->d_un.d_val);
            haveSoname = true;
        }
    }

    if (!strtabAddr || !haveSoname)
        return 0;

    const char* soname = reinterpret_cast<const char*>(strtabAddr + sonameOff);
    const char* sonameSlash = strrchr(soname, '/');
    const char* sonameBase  = sonameSlash ? sonameSlash + 1 : soname;

    bool sonameMatch = query && *query && soname[0] && strstr(sonameBase, query);
    if (!sonameMatch)
        return 0;

    ctx->matched_base = info->dlpi_addr;
    ctx->matched_end  = moduleHi;
    ctx->matched_path = fullPath[0] ? fullPath : soname;
    return 1;
}

} // namespace detail

// ============================================================================
// 7. Fallback: поиск модуля вручную через /proc/self/maps — sub_C85B8.
//    Используется, когда dl_iterate_phdr не дал результата.
// ============================================================================

namespace detail {

struct MapsLine {
    uint64_t    start = 0;
    uint64_t    end   = 0;
    char        perms[8] = {};
    uint64_t    offset = 0;
    std::string path;
};

// Разбор одной строки /proc/self/maps, формат подтверждён декомпилом:
// "%llx-%llx %7s %llx %*s %*s %511s"
inline bool ParseMapsLine(const std::string& line, MapsLine& out) {
    char permsBuf[8] = {};
    char pathBuf[512] = {};
    unsigned long long start = 0, end = 0, offset = 0;

    int n = std::sscanf(line.c_str(), "%llx-%llx %7s %llx %*s %*s %511s",
                         &start, &end, permsBuf, &offset, pathBuf);
    if (n < 4)
        return false;

    out.start  = start;
    out.end    = end;
    out.offset = offset;
    std::memcpy(out.perms, permsBuf, sizeof(permsBuf));
    out.path = (n >= 5) ? pathBuf : std::string();
    return true;
}

// Эквивалент sub_C9EE8: полностью прочитать fd в std::string.
// syscall(63, fd, buf, N) == read(); резервирует 0x8000 байт заранее.
inline bool ReadFdToString(int fd, std::string& out) {
    out.clear();
    out.reserve(0x8000);

    char buf[4096];
    for (;;) {
        ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0)
            return false;
        if (n == 0)
            break;
        out.append(buf, static_cast<size_t>(n));
    }
    return true;
}

inline bool ReadProcSelfMaps(std::string& out) {
    int fd = ::open("/proc/self/maps", O_RDONLY);
    if (fd < 0)
        return false;

    bool ok = ReadFdToString(fd, out);
    ::close(fd);
    return ok;
}

// Построчный итератор по уже прочитанному содержимому maps (без лишних копий).
template <typename Fn>
inline void ForEachMapsLine(const std::string& content, Fn&& fn) {
    size_t pos = 0;
    while (pos < content.size()) {
        size_t nl = content.find('\n', pos);
        size_t end = (nl == std::string::npos) ? content.size() : nl;
        MapsLine parsed;
        if (ParseMapsLine(content.substr(pos, end - pos), parsed))
            fn(parsed);
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
}

} // namespace detail

// Эквивалент sub_C85B8: найти модуль по подстроке имени через /proc/self/maps.
inline ModuleLookupResult FindModuleViaProcMaps(const char* nameSubstr) {
    ModuleLookupResult result;

    if (!nameSubstr || !*nameSubstr)
        return result;

    std::string maps;
    if (!detail::ReadProcSelfMaps(maps))
        return result;

    std::string foundPath;
    uint64_t    foundBase = 0;

    // ---- Первый проход: первая 'r'-мапа с offset==0 и совпадением имени ----
    detail::ForEachMapsLine(maps, [&](const detail::MapsLine& parsed) {
        if (!foundPath.empty()) return; // уже нашли — не перезаписываем
        if (parsed.path.empty()) return;
        if (parsed.offset != 0) return;
        if (parsed.perms[0] != 'r') return;

        if (parsed.path.find(nameSubstr) != std::string::npos) {
            foundBase = parsed.start;
            foundPath = parsed.path;
        }
    });

    if (foundPath.empty())
        return result; // не нашли вообще

    // ---- Второй проход: максимальный end среди всех строк с этим же path ----
    uint64_t maxEnd = 0;
    detail::ForEachMapsLine(maps, [&](const detail::MapsLine& parsed) {
        if (parsed.path == foundPath && parsed.end > maxEnd)
            maxEnd = parsed.end;
    });

    result.base = foundBase;
    result.path = std::move(foundPath);
    result.end  = maxEnd;
    return result;
}

// ============================================================================
// 8. Публичная точка входа — эквивалент sub_C81BC.
//    Сначала пробует dl_iterate_phdr (быстрый путь), при неудаче —
//    fallback на ручной парсинг /proc/self/maps.
// ============================================================================

inline ModuleLookupResult FindLoadedModule(const char* nameSubstr) {
    ModuleLookupResult out;

    if (!nameSubstr || !*nameSubstr)
        return out;

    detail::MatchCtx ctx{};
    ctx.query = nameSubstr;

    dl_iterate_phdr(detail::DlIteratePhdrCallback, &ctx);

    if (ctx.matched_base != 0) {
        out.base = ctx.matched_base;
        out.path = std::move(ctx.matched_path);
        out.end  = ctx.matched_end;
        return out;
    }

    // Fallback — как в оригинале при !data[1]
    return FindModuleViaProcMaps(nameSubstr);
}

} // namespace elf_resolver
