#pragma once
#include <cstdint>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <spdlog/spdlog.h>
#include <string>
#include <type_traits>
#include <utility>
#include <variant>
namespace orcusdns
{
    template <typename... Ts>
    std::string format_variant(const std::variant<Ts...>& v)
    {
        return std::visit(
            [](const auto& val) -> std::string {
                if constexpr (
                    std::is_same_v<std::decay_t<decltype(val)>, std::string>
                )
                    return val;
                else
                    return std::to_string(val);
            },
            v
        );
    }

    class config
    {
    public:
        using key_t   = std::string;
        using value_t = std::variant<std::string, uint16_t, uint64_t, double>;
        using property_t = std::pair<key_t, value_t>;

    private:
        std::shared_mutex              _rw_mutex;
        std::map<const key_t, value_t> _property_map;

    public:
        template <typename T>
        auto get(const key_t& key)
            -> std::conditional_t<std::is_fundamental_v<T>, T, const T&>
        {
            std::shared_lock lock{ _rw_mutex };
            return std::get<T>(_property_map.at(key));
        }

        template <typename T, typename V>
        const T& set(const key_t& key, V&& value)
        {
            std::unique_lock lock{ _rw_mutex };
            return std::get<T>(
                _property_map.insert_or_assign(key, std::forward<V>(value))
                    .first->second
            );
        }

        template <typename... Args>
        void emplace(key_t&& key, Args&&... args)
        {
            std::unique_lock lock{ _rw_mutex };
            _property_map.emplace(
                std::piecewise_construct,
                std::forward_as_tuple(std::forward<key_t>(key)),
                std::forward_as_tuple(std::forward<Args>(args)...)
            );
        }

    public:
        config(const config&) = delete;
        config(config&&)      = delete;
        config()
        {
            emplace("server.name", "orcusdns");
            emplace("server.port", 15353UL);
            emplace("server.thread_num", 8UL);
            emplace("server.buffer_size", 1024UL);
            emplace("server.reserved_concurrency", 256UL);
            emplace("server.max_concurrency", 16384UL);

            for (const auto& v : _property_map)
            {
                spdlog::info("config: {}={}", v.first, format_variant(v.second));
            }
        }
        ~config() = default;
    };
} // namespace orcusdns