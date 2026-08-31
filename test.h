#ifndef HARDENED_UNITY_RESOLVER_HPP
#define HARDENED_UNITY_RESOLVER_HPP

#pragma once

#include <string_view>
#include <vector>
#include <optional>
#include <shared_mutex>
#include <unordered_map>
#include <fstream>
#include <cstring>
#include <cstdint>
#include <sstream>
#include <sys/mman.h>

namespace HardenedTools {

    // Структура описания региона памяти
    struct MemoryRegion {
        uintptr_t start{0};
        uintptr_t end{0};
        size_t size{0};
    };

    // Оптимизированный сигнатурный сканер (Array of Bytes)
    class PatternScanner {
    private:
        struct ByteElement {
            uint8_t value{0};
            bool is_wildcard{false};
        };

        // Быстрый парсинг строки сигнатуры "E0 03 1F 2A ?? 00 80 D2" в вектор структур
        [[nodiscard]] static std::vector<ByteElement> ParsePattern(std::string_view pattern) noexcept {
            std::vector<ByteElement> parsed;
            parsed.reserve(pattern.length() / 3 + 1);

            size_t i = 0;
            while (i < pattern.length()) {
                if (pattern[i] == ' ') {
                    i++;
                    continue;
                }
                if (pattern[i] == '?') {
                    parsed.push_back({0, true});
                    i += (i + 1 < pattern.length() && pattern[i + 1] == '?') ? 2 : 1;
                } else if (i + 1 < pattern.length()) {
                    char high = pattern[i];
                    char low = pattern[i + 1];
                    
                    auto to_hex = [](char c) -> uint8_t {
                        if (c >= '0' && c <= '9') return c - '0';
                        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                        return 0;
                    };

                    uint8_t byte_val = (to_hex(high) << 4) | to_hex(low);
                    parsed.push_back({byte_val, false});
                    i += 2;
                } else {
                    i++;
                }
            }
            return parsed;
        }

    public:
        // Высокопроизводительный поиск сигнатуры внутри сырого диапазона памяти
        [[nodiscard]] static uintptr_t Scan(uintptr_t start, size_t size, std::string_view pattern) noexcept {
            const auto elements = ParsePattern(pattern);
            if (elements.empty() || size < elements.size()) return 0;

            const uint8_t* scan_start = reinterpret_cast<const uint8_t*>(start);
            const size_t max_idx = size - elements.size();
            const size_t element_count = elements.size();

            // Пре-минимизация первого байта для ускорения основного цикла
            const auto first_elem = elements[0];

            for (size_t i = 0; i <= max_idx; ++i) {
                // Быстрый отсев несовпадающего первого байта
                if (!first_elem.is_wildcard && scan_start[i] != first_elem.value) {
                    continue;
                }

                bool match = true;
                // Машинное побайтовое сопоставление
                for (size_t j = 1; j < element_count; ++j) {
                    if (!elements[j].is_wildcard && scan_start[i + j] != elements[j].value) {
                        match = false;
                        break;
                    }
                }

                if (match) {
                    return reinterpret_cast<uintptr_t>(&scan_start[i]);
                }
            }
            return 0;
        }
    };

    // Компонент эвристического поиска скрытой libil2cpp.so в анонимной памяти
    class HardenedModuleFinder {
    private:
        // Характерные ARM64 паттерны для Unity 2022.3 (рантайм IL2CPP)
        // Паттерн 1: Пролог il2cpp::vm::Runtime::Init или смежных систем (Инициализация подсистем)
        static constexpr std::string_view kUnity2022Prologue1 = "FF C3 00 D1 F6 57 01 A9 F4 4F 02 A9 FD 7B 03 A9 FD C3 00 91";
        // Паттерн 2: Механизм вызова методов из таблиц vtable / il2cpp_codegen_resolve
        static constexpr std::string_view kUnity2022Prologue2 = "F4 4F BE A9 FD 7B 01 A9 FD 43 00 91 F3 03 01 AA";

    public:
        [[nodiscard]] static std::optional<MemoryRegion> FindObfuscatedIl2Cpp() noexcept {
            std::ifstream maps_file("/proc/self/maps");
            if (!maps_file.is_open()) return std::nullopt;

            std::string line;
            while (std::getline(maps_file, line)) {
                // Ищем СТРОГО исполняемые регионы (r-xp)
                if (line.find("r-xp") == std::string_view::npos) continue;

                uintptr_t start_addr = 0;
                uintptr_t end_addr = 0;
                char perms[5]{0};

                if (std::sscanf(line.c_str(), "%lx-%lx %4s", &start_addr, &end_addr, perms) != 3) {
                    continue;
                }

                const size_t region_size = end_addr - start_addr;

                // Критерий 1: Жесткий фильтр размера под libil2cpp в современных тяжелых играх
                // Библиотека Unity 2022 после компиляции стрипнутых скриптов Standleo весит > 30MB
                if (region_size < 30 * 1024 * 1024 || region_size > 250 * 1024 * 1024) {
                    continue;
                }

                // Критерий 2: Эвристическое сканирование пролога Unity внутри первых 5 МБ региона
                // (Исполняемые точки входа рантайма всегда лежат ближе к началу секции .text)
                const size_t scan_depth = std::min(region_size, static_cast<size_t>(5 * 1024 * 1024));
                
                uintptr_t found_trigger = PatternScanner::Scan(start_addr, scan_depth, kUnity2022Prologue1);
                if (found_trigger == 0) {
                    found_trigger = PatternScanner::Scan(start_addr, scan_depth, kUnity2022Prologue2);
                }

                if (found_trigger != 0) {
                    // Цель идентифицирована по поведению компилятора, несмотря на Header Erasing
                    return MemoryRegion{
                        .start = start_addr,
                        .end = end_addr,
                        .size = region_size
                    };
                }
            }

            return std::nullopt;
        }
    };

    // Потокобезопасный менеджер скрытого резолва по сигнатурам
    class HardenedResolver {
    private:
        std::shared_mutex lock_;
        std::optional<MemoryRegion> il2cpp_region_{std::nullopt};
        bool is_initialized_{false};

        // Ленивая инициализация скрытого региона памяти игры
        bool EnsureInitialized() noexcept {
            if (is_initialized_) return il2cpp_region_.has_value();

            std::unique_lock<std::shared_mutex> unique_lock(lock_);
            if (!is_initialized_) {
                il2cpp_region_ = HardenedModuleFinder::FindObfuscatedIl2Cpp();
                is_initialized_ = true;
            }
            return il2cpp_region_.has_value();
        }

    public:
        explicit HardenedResolver() noexcept = default;
        ~HardenedResolver() = default;

        // Запрет любого копирования/перемещения структуры
        HardenedResolver(const HardenedResolver&) = delete;
        HardenedResolver& operator=(const HardenedResolver&) = delete;

        // Поиск адреса функции по АОВ-маске (заменяет классический поиск по строкам)
        [[nodiscard]] void* ResolveFunction(std::string_view aob_pattern) noexcept {
            if (!EnsureInitialized()) return nullptr;

            // Блокировка чтения (Shared Lock) для параллельной работы потоков игры
            std::shared_lock<std::shared_mutex> shared_lock(lock_);
            
            uintptr_t result = PatternScanner::Scan(
                il2cpp_region_->start, 
                il2cpp_region_->size, 
                aob_pattern
            );

            return reinterpret_cast<void*>(result);
        }

        // Получить базовый адрес региона для относительного оффсетинга
        [[nodiscard]] uintptr_t GetTargetBaseAddress() noexcept {
            if (!EnsureInitialized()) return 0;
            std::shared_lock<std::shared_mutex> shared_lock(lock_);
            return il2cpp_region_->start;
        }

        // Принудительный сброс состояния (например, при смене сцены или перезапуске)
        void ForceRescan() noexcept {
            std::unique_lock<std::shared_mutex> unique_lock(lock_);
            is_initialized_ = false;
            il2cpp_region_ = std::nullopt;
        }
    };

} // namespace HardenedTools

#endif // HARDENED_UNITY_RESOLVER_HPP

