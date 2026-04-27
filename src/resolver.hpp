#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <shared_mutex>
#include <string>
#include <vector>

#include <boost/asio.hpp>

#include "config.hpp"

namespace orcusdns
{

    namespace asio = boost::asio;

    class name
    {
    private:
        std::string _name;

    public:
        name()  = delete;
        ~name() = default;

        name(uint8_t* message, uint8_t* name, size_t message_len);

        operator std::string() noexcept
        {
            return _name;
        }
        operator const std::string() const noexcept
        {
            return _name;
        }
    };

    class record
    {
    };

    class resolver
    {
    public:
        using address_t = asio::ip::address;

    private:
        std::mutex _mutex;

        config& _config;

        std::shared_mutex                  _rr_mutex;
        std::multimap<std::string, record> _rr_storage;

    public:
        resolver(config& config);
        ~resolver() = default;

        // resolve a domain by query
        void resolve(uint8_t* buffer, size_t len);

        // resolve a domain by name
        void resolve(const name&);
    };
} // namespace orcusdns