#pragma once

#include "message.hpp"
#include <algorithm>
#include <boost/asio/ip/address.hpp>
#include <boost/thread.hpp>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <map>
#include <shared_mutex>
#include <string>
#include <variant>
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
        uint8_t*    _endp;

    public:
        name()  = delete;
        ~name() = default;

        // from a string, in this case, the end() is the byte after the zero token
        name(uint8_t* message, uint8_t* name, size_t message_len);

        // from a string, in this case, the end() is string.end()
        name(std::string&& string);

        const std::string& to_string() const;

        uint8_t* end();
    };

    class record
    {
    public:
        class soa
        {
        private:
            name        _mname;
            name        _rname;
            soa_postfix _postfix;

        public:
            soa()  = delete;
            ~soa() = default;

            soa(name&& mname, name&& rname, soa_postfix&& postfix);
        };

        using a    = std::array<uint8_t, 4>;
        using aaaa = std::array<uint8_t, 16>;
        // TODO

        using data_t     = std::variant<soa, a, aaaa>;
        using address4_t = asio::ip::address_v4;
        using address6_t = asio::ip::address_v6;

    private:
        std::string  _name;
        record_infix _infix;
        data_t*      _data;

        time_t _ctime;

    public:
        record();
        record(std::string&& name, data_t&& data, record_infix&& infix);
        ~record();

        bool               is_expired() const;
        const dns_type&    type() const;
        const std::string& name() const;
    };

    class resolver
    {
    public:
        using address_t         = asio::ip::address;
        using lock_t            = boost::upgrade_lock<std::shared_mutex>;
        using rolock_t          = std::shared_lock<std::shared_mutex>;
        using rwlock_t          = std::unique_lock<std::shared_mutex>;
        using upgrade_to_rwlock = boost::upgrade_to_unique_lock<std::shared_mutex>;

        using record_list_t = std::pair<std::shared_mutex, std::vector<record>>;

    private:
        std::mutex _mutex;
        config&    _config;

        // note: an SOA record must be inserted with A AAA record before unlock the mutex, also,
        // they should be expired at the same time. a zone must be locked before remove, due to any
        // insert/emplace/remove on map will not invalidate the iterator, a operation on
        // record_list_t will not lock the map. so, MUST lock the zone_t lock before unlock the
        // zone_storage lock
        std::shared_mutex                    _zone_storage_mutex;
        std::map<std::string, record_list_t> _zone_storage;

    public:
        resolver(config& config);
        ~resolver() = default;

        // resolve a domain by query
        using zone_t = std::pair<lock_t, decltype(_zone_storage)::const_iterator>;

        zone_t resolve(uint8_t* buffer, size_t len);

    private:
        // resolve a zone by qname and type
        zone_t _nested_resolve_zone(const std::string& name);
    };
} // namespace orcusdns