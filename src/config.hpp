#pragma once

#include <cstdint>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <type_traits>
#include <utility>
#include <variant>

#include <spdlog/spdlog.h>

namespace orcusdns
{
    template <typename... Ts>
    std::string format_variant(const std::variant<Ts...>& v)
    {
        return std::visit(
            [](const auto& val) -> std::string {
                if constexpr (std::is_same_v<std::decay_t<decltype(val)>, std::string>)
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
        using key_t      = std::string;
        using value_t    = std::variant<std::string, uint16_t, uint64_t, double>;
        using property_t = std::pair<key_t, value_t>;

    private:
        std::shared_mutex              _rw_mutex;
        std::map<const key_t, value_t> _property_map;

    public:
        template <typename T>
        auto get(const key_t& key) -> std::conditional_t<std::is_fundamental_v<T>, T, const T&>
        {
            std::shared_lock lock{ _rw_mutex };
            return std::get<T>(_property_map.at(key));
        }

        template <typename T, typename V>
        const T& set(const key_t& key, V&& value)
        {
            std::unique_lock lock{ _rw_mutex };
            return std::get<T>(
                _property_map.insert_or_assign(key, std::forward<V>(value)).first->second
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

            emplace("dns.root.a.v4", "198.41.0.4");
            emplace("dns.root.b.v4", "170.247.170.2");
            emplace("dns.root.c.v4", "192.33.4.12");
            emplace("dns.root.d.v4", "199.7.91.13");
            emplace("dns.root.e.v4", "192.203.230.10");
            emplace("dns.root.f.v4", "192.5.5.241");
            emplace("dns.root.g.v4", "192.112.36.4");
            emplace("dns.root.h.v4", "198.97.190.53");
            emplace("dns.root.i.v4", "192.36.148.17");
            emplace("dns.root.j.v4", "192.58.128.30");
            emplace("dns.root.k.v4", "193.0.14.129");
            emplace("dns.root.l.v4", "199.7.83.42");
            emplace("dns.root.m.v4", "202.12.27.33");
            emplace("dns.root.a.v6", "2001:503:ba3e::2:30");
            emplace("dns.root.b.v6", "2801:1b8:10::b");
            emplace("dns.root.c.v6", "2001:500:2::c");
            emplace("dns.root.d.v6", "2001:500:2d::d");
            emplace("dns.root.e.v6", "2001:500:a8::e");
            emplace("dns.root.f.v6", "2001:500:2f::f");
            emplace("dns.root.g.v6", "2001:500:12::d0d");
            emplace("dns.root.h.v6", "2001:500:1::53");
            emplace("dns.root.i.v6", "2001:7fe::53");
            emplace("dns.root.j.v6", "2001:503:c27::2:30");
            emplace("dns.root.k.v6", "2001:7fd::1");
            emplace("dns.root.l.v6", "2001:500:9f::42");
            emplace("dns.root.m.v6", "2001:dc3::35");

            assert(get<uint64_t>("server.buffer_size") == 512 * 2);

            for (const auto& v : _property_map)
            {
                spdlog::info("config: {}={}", v.first, format_variant(v.second));
            }
        }
        ~config() = default;
    };
} // namespace orcusdns